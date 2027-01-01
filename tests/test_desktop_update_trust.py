"""Синтетические тесты модели доверия и валидаторов обновлений (Этап 11)."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import ssl
import subprocess
import warnings
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chimera.desktop import (
    ALLOWED_DOWNLOAD_HOSTS,
    MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    MAX_INSTALLER_SIZE,
    SIGNATURE_FILENAME,
    TRUSTED_GITHUB_REPOSITORY,
    WINTRUST_SUCCESS,
    WINTRUST_UNTRUSTED_ROOT,
    AuthenticodeEvidence,
    ClientConfigError,
    ManifestValidationError,
    PinnedEd25519Key,
    PublisherTrustError,
    PublisherTrustStatus,
    ReleaseMetadataError,
    RollbackError,
    TrustMode,
    TrustPolicy,
    TrustPolicyError,
    UpdateChannel,
    VersionFormatError,
    check_rollback_protection,
    compare_versions,
    cross_validate_release_and_manifest,
    default_channel_for_version,
    default_unconfigured_trust_policy,
    evaluate_update_trust,
    expected_installer_name,
    is_newer_version,
    load_client_config,
    parse_detached_signature,
    parse_release_manifest,
    parse_semver,
    parse_trust_policy,
    select_release_candidate,
    serialize_release_manifest,
    sign_manifest_bytes,
    validate_download_redirect_url,
    validate_github_release,
    validate_release_asset_url,
    validate_tag_for_version,
    validate_tls_context,
    verify_artifact_integrity,
    verify_authenticode_evidence,
    verify_detached_manifest_signature,
)
from chimera.desktop.chooser_web import create_chooser_app
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.update_trust import MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES
from desktop import release_tools

ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_BYTES = b"MZ-synthetic-installer-payload"
SYNTHETIC_SHA256 = hashlib.sha256(SYNTHETIC_BYTES).hexdigest()
SYNTHETIC_SIZE = len(SYNTHETIC_BYTES)
CERT_FP_A = "a" * 64
CERT_FP_B = "b" * 64
CERT_FP_UNKNOWN = "c" * 64


def _make_keypair() -> tuple[Ed25519PrivateKey, PinnedEd25519Key]:
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes_raw()
    return private_key, PinnedEd25519Key(key_id="key-2026-01", public_key_bytes=public_bytes)


def _manifest_dict(
    *,
    version: str = "0.2.0",
    channel: str = "stable",
    sha256: str = SYNTHETIC_SHA256,
    size: int = SYNTHETIC_SIZE,
    **overrides: Any,
) -> dict[str, Any]:
    tag = f"v{version}"
    name = f"Chimera-Setup-{version}.exe"
    payload: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "product": "Chimera",
        "repository": TRUSTED_GITHUB_REPOSITORY,
        "channel": channel,
        "version": version,
        "tag": tag,
        "published_at": "2026-12-31T12:00:00Z",
        "installer": {
            "name": name,
            "url": f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/{tag}/{name}",
            "size": size,
            "sha256": sha256,
            "architecture": "x64",
            "format": "inno-setup",
        },
        "migration_head": "0001",
    }
    payload.update(overrides)
    return payload


def _github_release(
    version: str = "0.2.0",
    *,
    release_id: int = 101,
    draft: bool = False,
    prerelease: bool = False,
    sha256: str | None = SYNTHETIC_SHA256,
    size: int = SYNTHETIC_SIZE,
    include_manifest: bool = False,
    include_signature: bool = False,
) -> dict[str, Any]:
    tag = f"v{version}"
    name = f"Chimera-Setup-{version}.exe"
    base_url = f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/{tag}"
    installer: dict[str, Any] = {
        "id": release_id * 10 + 1,
        "name": name,
        "size": size,
        "browser_download_url": f"{base_url}/{name}",
    }
    if sha256 is not None:
        installer["digest"] = f"sha256:{sha256}"
    assets: list[dict[str, Any]] = [installer]
    if include_manifest:
        assets.append(
            {
                "id": release_id * 10 + 2,
                "name": MANIFEST_FILENAME,
                "size": 512,
                "browser_download_url": f"{base_url}/{MANIFEST_FILENAME}",
            }
        )
    if include_signature:
        assets.append(
            {
                "id": release_id * 10 + 3,
                "name": SIGNATURE_FILENAME,
                "size": 256,
                "browser_download_url": f"{base_url}/{SIGNATURE_FILENAME}",
            }
        )
    return {
        "id": release_id,
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "published_at": "2026-12-31T12:00:00Z",
        "html_url": f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/tag/{tag}",
        "assets": assets,
    }


def _write_artifact(tmp_path: Path, content: bytes = SYNTHETIC_BYTES) -> Path:
    artifact = tmp_path / "Chimera-Setup-0.2.0.exe"
    artifact.write_bytes(content)
    return artifact


# --- SemVer 2.0.0 и каналы ---


def test_semver_precedence_and_build_metadata() -> None:
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.2.0",
    ]
    shuffled = list(reversed(ordered))
    assert sorted(shuffled, key=lambda v: parse_semver(v).precedence_key()) == ordered
    assert compare_versions("1.0.0+build.1", "1.0.0+build.99") == 0
    assert is_newer_version("1.0.0", "1.0.0-rc.1") is True
    assert is_newer_version("1.0.0-beta.11", "1.0.0-beta.2") is True
    assert is_newer_version("1.0.0+build.2", "1.0.0+build.1") is False
    assert parse_semver("v2.3.4", allow_v_prefix=True).canonical == "2.3.4"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        " 1.0.0",
        "1.0.0 ",
        "v1.0.0",
        "V1.0.0",
        "01.0.0",
        "1.02.0",
        "1.0",
        "1.0.0-01",
        "1.0.0-rc..1",
        "1.0.0+",
        "1.0.0-alpha_1",
        "nightly",
    ],
)
def test_semver_rejects_invalid_strings(raw: str) -> None:
    with pytest.raises(VersionFormatError):
        parse_semver(raw, allow_v_prefix=False)


def test_default_channel_and_tag_validation() -> None:
    assert default_channel_for_version("0.1.0") is UpdateChannel.STABLE
    assert default_channel_for_version("0.1.0+build.5") is UpdateChannel.STABLE
    assert default_channel_for_version("0.2.0-alpha.1") is UpdateChannel.PREVIEW
    assert default_channel_for_version("0.2.0-rc.1") is UpdateChannel.PREVIEW

    assert (
        validate_tag_for_version("0.2.0", "v0.2.0", channel=UpdateChannel.STABLE).canonical
        == "0.2.0"
    )
    assert (
        validate_tag_for_version("0.2.0-rc.1", "v0.2.0-rc.1", channel=UpdateChannel.PREVIEW)
        is not None
    )

    with pytest.raises(VersionFormatError):
        validate_tag_for_version("0.2.0-rc.1", "v0.2.0-rc.1", channel=UpdateChannel.STABLE)
    with pytest.raises(VersionFormatError):
        validate_tag_for_version("0.2.0", "v0.2.0", channel=UpdateChannel.PREVIEW)
    with pytest.raises(VersionFormatError):
        validate_tag_for_version("0.2.0", "v0.2.0-rebuild", channel=UpdateChannel.STABLE)
    with pytest.raises(VersionFormatError):
        validate_tag_for_version("0.2.0+build.1", "v0.2.0+build.1", channel=UpdateChannel.STABLE)
    with pytest.raises(VersionFormatError):
        expected_installer_name("0.2.0+build.1")


# --- Манифест desktop-update.json ---


def test_release_manifest_parse_and_roundtrip() -> None:
    stable = parse_release_manifest(json.dumps(_manifest_dict()))
    serialized = serialize_release_manifest(stable)
    reparsed = parse_release_manifest(serialized)
    assert reparsed == stable
    assert reparsed.channel is UpdateChannel.STABLE
    assert reparsed.installer.name == "Chimera-Setup-0.2.0.exe"

    preview = parse_release_manifest(_manifest_dict(version="0.3.0-beta.1", channel="preview"))
    assert preview.channel is UpdateChannel.PREVIEW
    assert preview.version.is_prerelease is True


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.update({"extra": 1}),
        lambda d: d.update({"schema_version": True}),
        lambda d: d.update({"schema_version": 2}),
        lambda d: d.update({"product": "Manticore"}),
        lambda d: d.update({"repository": "UnicornisIT/manticore"}),
        lambda d: d.update({"repository": "attacker/chimera"}),
        lambda d: d.update({"channel": "preview"}),
        lambda d: d.update({"tag": "v0.2.1"}),
        lambda d: d.update({"version": "v0.2.0"}),
        lambda d: d.update({"published_at": "2026-12-31T12:00:00"}),
        lambda d: d.update({"published_at": "2026-12-31T15:00:00+03:00"}),
        lambda d: d.update({"migration_head": "bad head with spaces"}),
        lambda d: d.update({"min_windows_version": "win11"}),
        lambda d: d.update({"release_notes_sha256": "XYZ"}),
        lambda d: d["installer"].update({"extra": True}),
        lambda d: d["installer"].update({"name": "Manticore-Setup-0.2.0.exe"}),
        lambda d: d["installer"].update({"size": 0}),
        lambda d: d["installer"].update({"size": True}),
        lambda d: d["installer"].update({"size": MAX_INSTALLER_SIZE + 1}),
        lambda d: d["installer"].update({"sha256": SYNTHETIC_SHA256.upper()}),
        lambda d: d["installer"].update({"sha256": "abcd"}),
        lambda d: d["installer"].update({"architecture": "x86"}),
        lambda d: d["installer"].update({"format": "msi"}),
        lambda d: d["installer"].update(
            {
                "url": f"http://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0/Chimera-Setup-0.2.0.exe"
            }
        ),
        lambda d: d["installer"].update({"url": "https://evil.test/Chimera-Setup-0.2.0.exe"}),
        lambda d: d["installer"].update(
            {
                "url": f"https://github.com.evil.test/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0/Chimera-Setup-0.2.0.exe"
            }
        ),
        lambda d: d["installer"].update(
            {
                "url": f"https://user:pass@github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0/Chimera-Setup-0.2.0.exe"
            }
        ),
        lambda d: d["installer"].update(
            {
                "url": f"https://github.com:8443/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0/Chimera-Setup-0.2.0.exe"
            }
        ),
        lambda d: d["installer"].update(
            {
                "url": f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0/Chimera-Setup-0.2.0.exe?x=1"
            }
        ),
        lambda d: d["installer"].update(
            {
                "url": f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0/%2e%2e/Chimera-Setup-0.2.0.exe"
            }
        ),
    ],
)
def test_release_manifest_rejects_invalid_fields(mutator: Any) -> None:
    payload = _manifest_dict()
    mutator(payload)
    with pytest.raises(ManifestValidationError):
        parse_release_manifest(payload)


def test_release_manifest_rejects_strict_json_violations() -> None:
    duplicate = '{"a": 1, "a": 2}'
    with pytest.raises(ManifestValidationError):
        parse_release_manifest(duplicate)

    nan_payload = '{"schema_version": NaN}'
    with pytest.raises(ManifestValidationError):
        parse_release_manifest(nan_payload)

    with pytest.raises(ManifestValidationError):
        parse_release_manifest(b"\xff\xfe")

    with pytest.raises(ManifestValidationError):
        parse_release_manifest(b" " * (MAX_MANIFEST_BYTES + 1))

    with pytest.raises(ManifestValidationError):
        parse_release_manifest(b"[]")


# --- GitHub Releases metadata и выбор кандидата ---


def test_validate_github_release_and_cross_validation() -> None:
    raw = _github_release(
        "0.2.0",
        include_manifest=True,
        include_signature=True,
    )
    meta = validate_github_release(
        raw,
        channel=UpdateChannel.STABLE,
        require_manifest_assets=True,
    )
    assert meta.version.canonical == "0.2.0"
    assert meta.manifest_asset is not None
    assert meta.signature_asset is not None

    manifest = parse_release_manifest(_manifest_dict())
    cross_validate_release_and_manifest(meta, manifest)

    mismatch_size = parse_release_manifest(_manifest_dict(size=SYNTHETIC_SIZE + 1))
    with pytest.raises(ManifestValidationError):
        cross_validate_release_and_manifest(meta, mismatch_size)

    mismatch_sha = parse_release_manifest(_manifest_dict(sha256="f" * 64))
    with pytest.raises(ManifestValidationError):
        cross_validate_release_and_manifest(meta, mismatch_sha)


def test_validate_github_release_rejects_bad_metadata() -> None:
    with pytest.raises(ReleaseMetadataError):
        bad_tag = _github_release("0.2.0")
        bad_tag["tag_name"] = "v01.2.0"
        validate_github_release(bad_tag, channel=UpdateChannel.STABLE)
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(_github_release("0.2.0", draft=True), channel=UpdateChannel.STABLE)
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(
            _github_release("0.2.0", prerelease=True), channel=UpdateChannel.STABLE
        )
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(_github_release("0.2.0-rc.1"), channel=UpdateChannel.STABLE)
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(_github_release("0.2.0"), channel=UpdateChannel.PREVIEW)
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(_github_release("0.2.0", sha256=None), channel=UpdateChannel.STABLE)
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(
            _github_release("0.2.0"),
            channel=UpdateChannel.STABLE,
            require_manifest_assets=True,
        )

    duplicate_assets = _github_release("0.2.0")
    duplicate_assets["assets"].append(dict(duplicate_assets["assets"][0]))
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(duplicate_assets, channel=UpdateChannel.STABLE)

    bad_html = _github_release("0.2.0")
    bad_html["html_url"] = "https://github.com/UnicornisIT/manticore/releases/tag/v0.2.0"
    with pytest.raises(ReleaseMetadataError):
        validate_github_release(bad_html, channel=UpdateChannel.STABLE)


def test_select_release_candidate_semver_and_no_silent_fallback() -> None:
    releases = [
        _github_release("9.0.0", release_id=1, draft=True),
        {"id": 2, "tag_name": "nightly", "draft": False, "prerelease": True, "assets": []},
        _github_release("0.2.0-beta.2", release_id=3, prerelease=True),
        _github_release("0.2.0-beta.11", release_id=4, prerelease=True),
        _github_release("0.1.5", release_id=5),
    ]
    stable = select_release_candidate(releases, channel=UpdateChannel.STABLE)
    assert stable is not None and stable.version.canonical == "0.1.5"

    preview = select_release_candidate(releases, channel=UpdateChannel.PREVIEW)
    assert preview is not None and preview.version.canonical == "0.2.0-beta.11"

    releases_with_stable = [*releases, _github_release("0.2.0", release_id=6)]
    graduated = select_release_candidate(
        releases_with_stable,
        channel=UpdateChannel.PREVIEW,
        allow_stable_graduation=True,
    )
    assert graduated is not None and graduated.version.canonical == "0.2.0"
    assert graduated.channel is UpdateChannel.STABLE

    assert (
        select_release_candidate(
            [_github_release("0.2.0-alpha.1", release_id=7, prerelease=True)],
            channel=UpdateChannel.STABLE,
        )
        is None
    )

    # Повреждённый новейший релиз обязан дать ошибку без отката к 0.1.5.
    broken_newest = [
        _github_release("0.1.5", release_id=10),
        _github_release("0.3.0", release_id=11, sha256=None),
    ]
    with pytest.raises(ReleaseMetadataError):
        select_release_candidate(broken_newest, channel=UpdateChannel.STABLE)

    duplicate_best = [
        _github_release("0.2.0", release_id=12),
        _github_release("0.2.0", release_id=13),
    ]
    with pytest.raises(ReleaseMetadataError):
        select_release_candidate(duplicate_best, channel=UpdateChannel.STABLE)


# --- Подлинность издателя: SHA-256 != доверие, Ed25519, Authenticode ---


def test_sha256_alone_is_never_trusted(tmp_path: Path) -> None:
    artifact = _write_artifact(tmp_path)
    integrity = verify_artifact_integrity(
        artifact,
        expected_size=SYNTHETIC_SIZE,
        expected_sha256=SYNTHETIC_SHA256,
    )
    assert integrity.ok is True
    assert integrity.publisher_authenticated is False

    manifest_bytes = serialize_release_manifest(parse_release_manifest(_manifest_dict()))
    release = validate_github_release(_github_release("0.2.0"), channel=UpdateChannel.STABLE)
    policy = default_unconfigured_trust_policy()
    assert policy.can_trust_updates is False

    with pytest.raises(PublisherTrustError, match="SHA-256"):
        evaluate_update_trust(
            current_version="0.1.0",
            policy=policy,
            release=release,
            manifest_bytes=manifest_bytes,
            artifact_path=artifact,
        )


def test_detached_ed25519_verification_and_rotation(tmp_path: Path) -> None:
    private_a, pinned_a = _make_keypair()
    private_b = Ed25519PrivateKey.generate()
    pinned_b = PinnedEd25519Key(
        key_id="key-2026-02",
        public_key_bytes=private_b.public_key().public_bytes_raw(),
    )
    unpinned_private = Ed25519PrivateKey.generate()

    manifest_bytes = serialize_release_manifest(parse_release_manifest(_manifest_dict()))
    sig_a = sign_manifest_bytes(manifest_bytes, private_key=private_a, key_id=pinned_a.key_id)
    sig_b = sign_manifest_bytes(manifest_bytes, private_key=private_b, key_id=pinned_b.key_id)
    sig_unknown = sign_manifest_bytes(
        manifest_bytes, private_key=unpinned_private, key_id="key-rogue"
    )

    policy = TrustPolicy(
        require_mode=TrustMode.DETACHED_ED25519,
        manifest_ed25519_public_keys=(pinned_a, pinned_b),
    )
    artifact = _write_artifact(tmp_path)
    release = validate_github_release(_github_release("0.2.0"), channel=UpdateChannel.STABLE)

    for expected_key, sig in ((pinned_a.key_id, sig_a), (pinned_b.key_id, sig_b)):
        verdict = evaluate_update_trust(
            current_version="0.1.0",
            policy=policy,
            release=release,
            manifest_bytes=manifest_bytes,
            signature_bytes=sig,
            artifact_path=artifact,
        )
        assert verdict.trusted is True
        assert verdict.status is PublisherTrustStatus.TRUSTED_DETACHED_ED25519
        assert verdict.detached_key_id == expected_key

    # Неизвестный ключ.
    with pytest.raises(PublisherTrustError):
        verify_detached_manifest_signature(manifest_bytes, sig_unknown, policy)

    # Изменённый байт манифеста.
    tampered_manifest = manifest_bytes.replace(b"0001", b"0002")
    with pytest.raises(PublisherTrustError):
        verify_detached_manifest_signature(tampered_manifest, sig_a, policy)

    # Повреждённый байт подписи.
    parsed_sig = json.loads(sig_a.decode("utf-8"))
    raw_sig = bytearray(base64.b64decode(parsed_sig["signature"]))
    raw_sig[0] ^= 0xFF
    parsed_sig["signature"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    with pytest.raises(PublisherTrustError):
        verify_detached_manifest_signature(
            manifest_bytes, json.dumps(parsed_sig).encode("utf-8"), policy
        )

    # Переполнение размера и неизвестный ключ в JSON-файле подписи.
    with pytest.raises(PublisherTrustError):
        parse_detached_signature(b"x" * (MAX_SIGNATURE_BYTES + 1))
    extra_sig = json.loads(sig_a.decode("utf-8"))
    extra_sig["extra"] = "no"
    with pytest.raises(PublisherTrustError):
        parse_detached_signature(json.dumps(extra_sig))


def test_authenticode_evidence_and_untrusted_root_policy() -> None:
    strict_policy = TrustPolicy(
        require_mode=TrustMode.AUTHENTICODE,
        authenticode_cert_sha256=(CERT_FP_A,),
        allow_pinned_untrusted_root=False,
    )
    valid = AuthenticodeEvidence(
        signed=True,
        signer_cert_sha256=CERT_FP_A,
        win_verify_trust_status=WINTRUST_SUCCESS,
        timestamped=True,
    )
    assert verify_authenticode_evidence(valid, strict_policy) == CERT_FP_A

    # Неподписанный / чужой / повреждённый / отозванный / просроченный.
    for bad in (
        AuthenticodeEvidence(False, CERT_FP_A, WINTRUST_SUCCESS),
        AuthenticodeEvidence(True, CERT_FP_UNKNOWN, WINTRUST_SUCCESS),
        AuthenticodeEvidence(True, CERT_FP_A, 0x80096010),  # TRUST_E_BAD_DIGEST
        AuthenticodeEvidence(True, CERT_FP_A, 0x800B010C),  # CERT_E_REVOKED
        AuthenticodeEvidence(True, CERT_FP_A, 0x800B0101),  # CERT_E_EXPIRED
        AuthenticodeEvidence(True, CERT_FP_A, 0x800B0100),  # TRUST_E_NOSIGNATURE
        AuthenticodeEvidence(True, CERT_FP_A, WINTRUST_UNTRUSTED_ROOT),
    ):
        with pytest.raises(PublisherTrustError):
            verify_authenticode_evidence(bad, strict_policy)

    # Самоподписанный закреплённый сертификат допускается только при явном флаге.
    pinned_root_policy = TrustPolicy(
        require_mode=TrustMode.AUTHENTICODE,
        authenticode_cert_sha256=(CERT_FP_A,),
        allow_pinned_untrusted_root=True,
    )
    assert (
        verify_authenticode_evidence(
            AuthenticodeEvidence(True, CERT_FP_A, WINTRUST_UNTRUSTED_ROOT),
            pinned_root_policy,
        )
        == CERT_FP_A
    )
    with pytest.raises(PublisherTrustError):
        verify_authenticode_evidence(
            AuthenticodeEvidence(True, CERT_FP_UNKNOWN, WINTRUST_UNTRUSTED_ROOT),
            pinned_root_policy,
        )


def test_combined_trust_modes_and_no_fallback_on_tampering(tmp_path: Path) -> None:
    private_key, pinned_key = _make_keypair()
    manifest_bytes = serialize_release_manifest(parse_release_manifest(_manifest_dict()))
    sig_bytes = sign_manifest_bytes(manifest_bytes, private_key=private_key, key_id="key-2026-01")
    artifact = _write_artifact(tmp_path)
    release = validate_github_release(_github_release("0.2.0"), channel=UpdateChannel.STABLE)
    good_auth = AuthenticodeEvidence(True, CERT_FP_A, WINTRUST_SUCCESS)
    bad_auth = AuthenticodeEvidence(True, CERT_FP_UNKNOWN, WINTRUST_SUCCESS)

    both_policy = TrustPolicy(
        require_mode=TrustMode.BOTH,
        authenticode_cert_sha256=(CERT_FP_A,),
        manifest_ed25519_public_keys=(pinned_key,),
    )
    verdict = evaluate_update_trust(
        current_version="0.1.0",
        policy=both_policy,
        release=release,
        manifest_bytes=manifest_bytes,
        signature_bytes=sig_bytes,
        authenticode=good_auth,
        artifact_path=artifact,
    )
    assert verdict.status is PublisherTrustStatus.TRUSTED_BOTH

    with pytest.raises(PublisherTrustError):
        evaluate_update_trust(
            current_version="0.1.0",
            policy=both_policy,
            release=release,
            manifest_bytes=manifest_bytes,
            signature_bytes=sig_bytes,
            authenticode=None,
            artifact_path=artifact,
        )

    either_policy = TrustPolicy(
        require_mode=TrustMode.AUTHENTICODE_OR_DETACHED,
        authenticode_cert_sha256=(CERT_FP_A,),
        manifest_ed25519_public_keys=(pinned_key,),
    )
    only_sig = evaluate_update_trust(
        current_version="0.1.0",
        policy=either_policy,
        manifest_bytes=manifest_bytes,
        signature_bytes=sig_bytes,
    )
    assert only_sig.status is PublisherTrustStatus.TRUSTED_DETACHED_ED25519

    # Повреждённое второе доказательство запрещает тихий переход на первое.
    with pytest.raises(PublisherTrustError):
        evaluate_update_trust(
            current_version="0.1.0",
            policy=either_policy,
            manifest_bytes=manifest_bytes,
            signature_bytes=sig_bytes,
            authenticode=bad_auth,
        )


# --- Защита от отката, политика TLS/URL и целостность ---


def test_rollback_protection() -> None:
    check_rollback_protection("0.2.0", "0.1.0")
    check_rollback_protection("0.2.0", "0.2.0-rc.1")
    check_rollback_protection("0.3.0", "0.1.0", min_version="0.2.0")

    for candidate, current, floor in (
        ("0.2.0", "0.2.0", None),
        ("0.1.9", "0.2.0", None),
        ("0.2.0-rc.1", "0.2.0", None),
        ("0.1.5", "0.1.0", "0.2.0"),
    ):
        with pytest.raises(RollbackError):
            check_rollback_protection(candidate, current, min_version=floor)


def test_trust_policy_tls_and_redirect_restrictions() -> None:
    assert parse_trust_policy(
        {
            "schema_version": 1,
            "product": "Chimera",
            "repository": TRUSTED_GITHUB_REPOSITORY,
            "require_mode": "authenticode",
            "authenticode_cert_sha256": [CERT_FP_A],
            "allowed_download_hosts": list(ALLOWED_DOWNLOAD_HOSTS),
            "tls_verify": True,
        }
    ).can_trust_updates

    for bad_policy in (
        {"repository": "UnicornisIT/manticore"},
        {"tls_verify": False},
        {"allow_unsigned_updates": True},
        {"update_server_url": "https://evil.test"},
        {"require_mode": "authenticode", "authenticode_cert_sha256": ["0" * 64]},
        {"require_mode": "authenticode", "authenticode_cert_sha256": []},
        {"require_mode": "detached-ed25519", "manifest_ed25519_public_keys": []},
        {"allowed_download_hosts": ["evil.test"]},
        {"min_version": "v0.2.0"},
    ):
        with pytest.raises(TrustPolicyError):
            parse_trust_policy(bad_policy)

    validate_download_redirect_url("https://objects.githubusercontent.com/path/asset.exe")
    with pytest.raises(ReleaseMetadataError):
        validate_download_redirect_url("http://objects.githubusercontent.com/path/asset.exe")
    with pytest.raises(ReleaseMetadataError):
        validate_download_redirect_url("https://evil.example/asset.exe")
    with pytest.raises(ReleaseMetadataError):
        validate_release_asset_url(
            "https://github.com/evil/chimera/releases/download/v0.2.0/Chimera-Setup-0.2.0.exe",
            tag="v0.2.0",
            asset_name="Chimera-Setup-0.2.0.exe",
            repository="evil/chimera",
        )

    secure_ctx = ssl.create_default_context()
    secure_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    validate_tls_context(secure_ctx)

    no_hostname = ssl.create_default_context()
    no_hostname.check_hostname = False
    with pytest.raises(TrustPolicyError):
        validate_tls_context(no_hostname)

    no_verify = ssl.create_default_context()
    no_verify.check_hostname = False
    no_verify.verify_mode = ssl.CERT_NONE
    with pytest.raises(TrustPolicyError):
        validate_tls_context(no_verify)

    old_tls = ssl.create_default_context()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        old_tls.minimum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises(TrustPolicyError):
        validate_tls_context(old_tls)


def test_artifact_integrity_rejects_tampering_and_links(tmp_path: Path) -> None:
    artifact = _write_artifact(tmp_path, SYNTHETIC_BYTES)
    tampered = _write_artifact(tmp_path, b"X" * SYNTHETIC_SIZE)
    with pytest.raises(ManifestValidationError):
        verify_artifact_integrity(
            tampered,
            expected_size=SYNTHETIC_SIZE,
            expected_sha256=SYNTHETIC_SHA256,
        )
    with pytest.raises(ManifestValidationError):
        verify_artifact_integrity(
            artifact,
            expected_size=SYNTHETIC_SIZE + 1,
            expected_sha256=SYNTHETIC_SHA256,
        )

    link = tmp_path / "installer-link.exe"
    try:
        link.symlink_to(artifact)
    except OSError:
        if os.name != "nt":
            raise
        dir_link = tmp_path / "dir-link"
        target_dir = tmp_path / "real-dir"
        target_dir.mkdir()
        (target_dir / "Chimera-Setup-0.2.0.exe").write_bytes(SYNTHETIC_BYTES)
        result = subprocess.run(  # noqa: S603
            [
                str(Path(os.environ["SYSTEMROOT"]) / "System32/cmd.exe"),
                "/d",
                "/c",
                "mklink",
                "/J",
                str(dir_link),
                str(target_dir),
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode:
            pytest.skip("Windows не разрешила создание ссылки или junction на тестовом томе")
        link = dir_link / "Chimera-Setup-0.2.0.exe"

    with pytest.raises(ManifestValidationError):
        verify_artifact_integrity(
            link,
            expected_size=SYNTHETIC_SIZE,
            expected_sha256=SYNTHETIC_SHA256,
        )


# --- Запрет подмены источника из UI/конфига и отсутствие запуска установщика ---


@pytest.mark.parametrize(
    "extra_key,extra_value",
    [
        ("update_url", "https://evil.test"),
        ("update_repository", "evil/chimera"),
        ("update_server_url", "https://evil.test"),
        ("allow_unsigned_updates", True),
        ("trust_policy", {}),
        ("tls_verify", False),
    ],
)
def test_client_config_rejects_update_source_overrides(
    tmp_path: Path, extra_key: str, extra_value: Any
) -> None:
    cfg_path = tmp_path / "client-config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "version": 1,
                "mode": "local",
                "server_url": None,
                "remember": True,
                extra_key: extra_value,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ClientConfigError):
        load_client_config(tmp_path)


def test_ui_api_and_routes_expose_no_update_override_or_installer_exec(tmp_path: Path) -> None:
    import inspect

    expected_api_methods = {
        "cancel",
        "cancel_connection",
        "check_for_update",
        "dismiss_update_notice",
        "download_update",
        "get_client_info",
        "get_connection_state",
        "get_startup_state",
        "get_state",
        "get_update_channels",
        "get_update_status",
        "install_update",
        "open_external_url",
        "open_mode_chooser",
        "retry_connection",
        "submit_choice",
    }
    api_methods = {name for name in dir(ModeChooserApi) if not name.startswith("_")}
    assert api_methods == expected_api_methods
    assert not any("trust" in name or "tls" in name for name in api_methods)
    install_params = list(inspect.signature(ModeChooserApi.install_update).parameters)
    assert install_params == ["self", "channel"]

    controller = DesktopController(config_dir=tmp_path / "cfg", data_dir=tmp_path / "data")
    app = create_chooser_app(controller, authority="127.0.0.1:59301")
    rules = {rule.rule for rule in app.url_map.iter_rules()}
    assert not any("update" in rule or "install" in rule for rule in rules)

    source = (ROOT / "chimera" / "desktop" / "update_trust.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)
    assert "subprocess" not in imported_modules
    assert "urllib.request" not in imported_modules
    assert "http.client" not in imported_modules


# --- Интеграция с desktop/release_tools.py ---


def test_release_tools_tag_check_and_manifest_generation(tmp_path: Path) -> None:
    assert (
        release_tools.validate_release_tag(
            "0.2.0", "v0.2.0", channel=UpdateChannel.STABLE
        ).canonical
        == "0.2.0"
    )
    with pytest.raises(VersionFormatError):
        release_tools.validate_release_tag("0.2.0", "v0.2.1", channel=UpdateChannel.STABLE)

    installer = tmp_path / "Chimera-Setup-0.2.0.exe"
    installer.write_bytes(SYNTHETIC_BYTES)
    output = tmp_path / MANIFEST_FILENAME
    manifest = release_tools.generate_release_manifest(
        "0.2.0",
        channel=UpdateChannel.STABLE,
        installer_path=installer,
        published_at=datetime(2026, 12, 31, 12, 0, tzinfo=UTC),
        head="0001",
        output_path=output,
    )
    reparsed = parse_release_manifest(output.read_bytes())
    assert reparsed == manifest
    assert reparsed.installer.sha256 == SYNTHETIC_SHA256
    assert reparsed.installer.size == SYNTHETIC_SIZE
    assert reparsed.migration_head == "0001"
