"""Утилиты сборки и выпуска Windows Desktop-клиента Chimera.

Модуль проверяет соответствие версии ``VERSION``, тега релиза и канала,
формирует ресурс версии Windows, ``build-metadata.json``, встроенную политику
доверия ``trusted_update.json``, ``SHA256SUMS.txt``, манифест
``desktop-update.json``, отделённую подпись Ed25519 ``desktop-update.json.sig``
и проверяет согласованность артефактов перед публикацией релиза.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from alembic.script import ScriptDirectory  # noqa: E402

from chimera.core.migrations import alembic_config  # noqa: E402
from chimera.desktop.update_trust import (  # noqa: E402
    ALLOWED_DOWNLOAD_HOSTS,
    MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    MAX_INSTALLER_SIZE,
    SIGNATURE_FILENAME,
    TRUST_POLICY_SCHEMA_VERSION,
    TRUSTED_GITHUB_HOST,
    TRUSTED_GITHUB_REPOSITORY,
    TRUSTED_PRODUCT,
    AuthenticodeEvidence,
    InstallerArtifact,
    ManifestValidationError,
    PinnedEd25519Key,
    PublisherTrustError,
    ReleaseManifest,
    SemVer,
    TrustMode,
    TrustPolicy,
    UpdateChannel,
    VersionFormatError,
    default_channel_for_version,
    default_unconfigured_trust_policy,
    expected_installer_name,
    expected_release_tag,
    parse_release_manifest,
    parse_semver,
    parse_trust_policy,
    serialize_release_manifest,
    sign_manifest_bytes,
    validate_tag_for_version,
    verify_authenticode_evidence,
    verify_detached_manifest_signature,
)


def read_version(root: Path = ROOT) -> str:
    raw = (root / "VERSION").read_text(encoding="utf-8-sig").strip()
    return parse_semver(raw, allow_v_prefix=False).canonical


def infer_channel(version: str | SemVer) -> UpdateChannel:
    return default_channel_for_version(version)


def validate_release_tag(version: str, tag: str, *, channel: UpdateChannel) -> SemVer:
    return validate_tag_for_version(version, tag, channel=channel)


def validate_release_tag_auto(
    version: str,
    tag: str,
    *,
    allow_prerelease: bool = False,
) -> tuple[SemVer, UpdateChannel]:
    ver = parse_semver(version, allow_v_prefix=False, allow_build_metadata=False)
    channel = infer_channel(ver)
    if channel is UpdateChannel.PREVIEW and not allow_prerelease:
        raise VersionFormatError("Предварительная версия требует явного флага --allow-prerelease.")
    validate_tag_for_version(ver, tag, channel=channel)
    return ver, channel


def migration_head() -> str:
    script = ScriptDirectory.from_config(alembic_config("sqlite:///unused.db"))
    head = script.get_current_head()
    if not head:
        raise RuntimeError("Could not determine Alembic migration head revision.")
    return head


def git_commit(root: Path = ROOT) -> str:
    completed = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    commit = completed.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RuntimeError(f"Unexpected git commit hash: {commit!r}.")
    return commit


def generate_version_resource(version: str, output_path: Path | None = None) -> Path:
    import importlib

    versioninfo: Any = importlib.import_module("PyInstaller.utils.win32.versioninfo")
    fixed_file_info = versioninfo.FixedFileInfo
    string_file_info = versioninfo.StringFileInfo
    string_struct = versioninfo.StringStruct
    string_table = versioninfo.StringTable
    var_file_info = versioninfo.VarFileInfo
    var_struct = versioninfo.VarStruct
    vs_version_info = versioninfo.VSVersionInfo

    numeric = [int(item) for item in re.split(r"[-+]", version)[0].split(".")]
    while len(numeric) < 4:
        numeric.append(0)
    parts = (numeric[0], numeric[1], numeric[2], numeric[3])

    resource = vs_version_info(
        ffi=fixed_file_info(
            filevers=parts,
            prodvers=parts,
            mask=0x3F,
            flags=0,
            OS=0x40004,
            fileType=0x1,
            subtype=0x0,
            date=(0, 0),
        ),
        kids=[
            string_file_info(
                [
                    string_table(
                        "041904B0",
                        [
                            string_struct("CompanyName", "UnicornisIT"),
                            string_struct(
                                "FileDescription",
                                "Chimera — рабочее место куратора учебных групп",
                            ),
                            string_struct("FileVersion", version),
                            string_struct("InternalName", "Chimera"),
                            string_struct("OriginalFilename", "Chimera.exe"),
                            string_struct("ProductName", "Chimera"),
                            string_struct("ProductVersion", version),
                        ],
                    )
                ]
            ),
            var_file_info([var_struct("Translation", [0x0419, 1200])]),
        ],
    )
    target = output_path or (ROOT / "build" / "windows-version.txt")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(str(resource), encoding="utf-8")
    return target


def generate_build_metadata(
    version: str,
    *,
    head: str | None = None,
    commit: str | None = None,
    output_path: Path | None = None,
) -> dict[str, str]:
    payload = {
        "version": version,
        "migration_head": head if head is not None else migration_head(),
        "commit": commit if commit is not None else git_commit(),
    }
    target = output_path or (ROOT / "build" / "build-metadata.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def load_ed25519_private_key(raw: bytes | str) -> Ed25519PrivateKey:
    """Загружает приватный ключ Ed25519 из PEM PKCS8, base64 (32 байта) или hex (64)."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    stripped = raw_bytes.strip()
    if not stripped:
        raise PublisherTrustError("Файл приватного ключа Ed25519 пуст.")
    if b"BEGIN " in stripped:
        try:
            loaded = serialization.load_pem_private_key(stripped, password=None)
        except (TypeError, ValueError):
            raise PublisherTrustError("Не удалось прочитать приватный PEM-ключ Ed25519.") from None
        if not isinstance(loaded, Ed25519PrivateKey):
            raise PublisherTrustError("Переданный PEM-ключ не является ключом Ed25519.")
        return loaded

    try:
        text = stripped.decode("ascii")
    except UnicodeDecodeError:
        raise PublisherTrustError("Некорректный формат приватного ключа Ed25519.") from None
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        key_bytes = bytes.fromhex(text)
    else:
        try:
            key_bytes = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            raise PublisherTrustError("Некорректная кодировка приватного ключа Ed25519.") from None
    if len(key_bytes) != 32:
        raise PublisherTrustError("Приватный ключ Ed25519 должен иметь длину 32 байта.")
    return Ed25519PrivateKey.from_private_bytes(key_bytes)


def derive_ed25519_public_key_b64(private_key: Ed25519PrivateKey) -> str:
    """Возвращает открытый ключ Ed25519 в кодировке base64 (32 байта)."""
    return base64.b64encode(private_key.public_key().public_bytes_raw()).decode("ascii")


def generate_trust_policy(
    *,
    authenticode_certs: Sequence[str] = (),
    ed25519_public_keys: Sequence[tuple[str, str]] = (),
    require_mode: TrustMode | None = None,
    allow_pinned_untrusted_root: bool = False,
    min_version: str | None = None,
    output_path: Path | None = None,
) -> Path:
    """Формирует и проверяет встроенную политику доверия ``trusted_update.json``."""
    certs = [item.strip().lower() for item in authenticode_certs if item and item.strip()]
    keys = [
        {"key_id": key_id.strip(), "public_key": public_key.strip()}
        for key_id, public_key in ed25519_public_keys
    ]
    if require_mode is None:
        if certs and keys:
            selected_mode = TrustMode.BOTH
        elif certs:
            selected_mode = TrustMode.AUTHENTICODE
        elif keys:
            selected_mode = TrustMode.DETACHED_ED25519
        else:
            selected_mode = TrustMode.UNCONFIGURED
    else:
        selected_mode = require_mode

    payload: dict[str, Any] = {
        "schema_version": TRUST_POLICY_SCHEMA_VERSION,
        "product": TRUSTED_PRODUCT,
        "repository": TRUSTED_GITHUB_REPOSITORY,
        "require_mode": selected_mode.value,
        "authenticode_cert_sha256": certs,
        "manifest_ed25519_public_keys": keys,
        "allowed_download_hosts": list(ALLOWED_DOWNLOAD_HOSTS),
        "max_installer_size": MAX_INSTALLER_SIZE,
        "tls_verify": True,
        "allow_pinned_untrusted_root": bool(allow_pinned_untrusted_root),
    }
    if min_version is not None and min_version.strip():
        payload["min_version"] = parse_semver(
            min_version.strip(),
            allow_v_prefix=False,
            allow_build_metadata=False,
        ).canonical

    serialized = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    parse_trust_policy(serialized)
    target = output_path or (ROOT / "build" / "trusted_update.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(serialized)
    return target


def _file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def generate_checksums(
    version: str,
    *,
    root: Path = ROOT,
    installer_only: bool = False,
) -> Path:
    installer_path = root / "dist" / "installer" / f"Chimera-Setup-{version}.exe"
    if installer_only:
        candidates = [installer_path]
    else:
        candidates = [root / "dist" / "Chimera.exe", installer_path]
    existing = [path for path in candidates if path.is_file()]
    if not existing:
        raise FileNotFoundError("No built Windows artifacts found for checksum generation.")

    lines = [f"{_file_sha256(path)}  {path.name}" for path in existing]
    output = root / "dist" / "installer" / "SHA256SUMS.txt"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n", encoding="ascii")
    return output


def generate_release_manifest(
    version: str,
    *,
    channel: UpdateChannel | None = None,
    installer_path: Path | None = None,
    release_notes_path: Path | None = None,
    published_at: datetime | None = None,
    head: str | None = None,
    output_path: Path | None = None,
    root: Path = ROOT,
) -> ReleaseManifest:
    ver = parse_semver(version, allow_v_prefix=False, allow_build_metadata=False)
    resolved_channel = infer_channel(ver) if channel is None else channel
    tag = expected_release_tag(ver)
    validate_tag_for_version(ver, tag, channel=resolved_channel)
    installer_name = expected_installer_name(ver)
    artifact = installer_path or (root / "dist" / "installer" / installer_name)
    if not artifact.is_file():
        raise FileNotFoundError(artifact)
    if artifact.name != installer_name:
        raise ValueError(f"Expected installer named {installer_name!r}, got {artifact.name!r}.")

    release_notes_sha256: str | None = None
    if release_notes_path is not None and release_notes_path.is_file():
        release_notes_sha256 = _file_sha256(release_notes_path)

    timestamp = (published_at or datetime.now(UTC)).astimezone(UTC)
    url = (
        f"https://{TRUSTED_GITHUB_HOST}/{TRUSTED_GITHUB_REPOSITORY}"
        f"/releases/download/{tag}/{installer_name}"
    )
    manifest = ReleaseManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        product=TRUSTED_PRODUCT,
        repository=TRUSTED_GITHUB_REPOSITORY,
        channel=resolved_channel,
        version=ver,
        tag=tag,
        published_at=timestamp,
        installer=InstallerArtifact(
            name=installer_name,
            url=url,
            size=artifact.stat().st_size,
            sha256=_file_sha256(artifact),
        ),
        migration_head=head if head is not None else migration_head(),
        release_notes_sha256=release_notes_sha256,
    )
    serialized = serialize_release_manifest(manifest)
    parsed = parse_release_manifest(serialized)
    target = output_path or (root / "dist" / "installer" / MANIFEST_FILENAME)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(serialized)
    return parsed


def sign_release_manifest(
    manifest_path: Path,
    *,
    private_key: Ed25519PrivateKey,
    key_id: str,
    output_path: Path | None = None,
) -> Path:
    """Подписывает ``desktop-update.json`` ключом Ed25519 и сразу проверяет подпись."""
    manifest_bytes = manifest_path.read_bytes()
    signature_bytes = sign_manifest_bytes(
        manifest_bytes,
        private_key=private_key,
        key_id=key_id,
    )
    public_bytes = private_key.public_key().public_bytes_raw()
    verify_policy = TrustPolicy(
        require_mode=TrustMode.DETACHED_ED25519,
        manifest_ed25519_public_keys=(
            PinnedEd25519Key(key_id=key_id, public_key_bytes=public_bytes),
        ),
    )
    verify_detached_manifest_signature(manifest_bytes, signature_bytes, verify_policy)
    target = output_path or manifest_path.with_name(SIGNATURE_FILENAME)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(signature_bytes)
    return target


def _parse_checksums_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise FileNotFoundError(path)
    entries: dict[str, str] = {}
    for raw_line in path.read_text(encoding="ascii").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ManifestValidationError("Некорректная строка в SHA256SUMS.txt.")
        digest, name = parts[0].strip().lower(), parts[1].strip()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ManifestValidationError("Некорректный формат SHA-256 в SHA256SUMS.txt.")
        entries[name] = digest
    return entries


def verify_release_artifacts(
    version: str,
    *,
    channel: UpdateChannel | None = None,
    root: Path = ROOT,
    policy_path: Path | None = None,
    require_signed: bool = False,
    release_notes_path: Path | None = None,
    authenticode_inspector: Callable[[Path], AuthenticodeEvidence] | None = None,
) -> dict[str, object]:
    """Проверяет согласованность установщика, манифеста, SHA256SUMS и подписей."""
    ver = parse_semver(version, allow_v_prefix=False, allow_build_metadata=False)
    resolved_channel = infer_channel(ver) if channel is None else channel
    tag = expected_release_tag(ver)
    validate_tag_for_version(ver, tag, channel=resolved_channel)

    resolved_policy_path = (
        policy_path if policy_path is not None else (root / "build" / "trusted_update.json")
    )
    if policy_path is not None and not resolved_policy_path.is_file():
        raise FileNotFoundError(resolved_policy_path)
    if resolved_policy_path.is_file():
        policy = parse_trust_policy(resolved_policy_path.read_bytes())
    else:
        policy = default_unconfigured_trust_policy()

    if require_signed and not policy.can_trust_updates:
        raise PublisherTrustError(
            "Для подписанного выпуска требуется настроенная политика доверия издателя."
        )

    installer_dir = root / "dist" / "installer"
    installer_name = expected_installer_name(ver)
    installer_path = installer_dir / installer_name
    manifest_path = installer_dir / MANIFEST_FILENAME
    checksums_path = installer_dir / "SHA256SUMS.txt"
    signature_path = installer_dir / SIGNATURE_FILENAME

    if not installer_path.is_file():
        raise FileNotFoundError(installer_path)
    with installer_path.open("rb") as stream:
        header = stream.read(2)
    if header != b"MZ":
        raise ManifestValidationError("Установщик не начинается с заголовка PE/MZ.")
    actual_size = installer_path.stat().st_size
    if actual_size <= 0 or actual_size > policy.max_installer_size:
        raise ManifestValidationError("Размер установщика выходит за допустимые пределы.")
    actual_sha = _file_sha256(installer_path)

    manifest_bytes = manifest_path.read_bytes()
    manifest = parse_release_manifest(manifest_bytes, max_installer_size=policy.max_installer_size)
    if (
        manifest.version.canonical != ver.canonical
        or manifest.tag != tag
        or manifest.channel is not resolved_channel
        or manifest.installer.name != installer_name
        or manifest.installer.size != actual_size
        or not hmac.compare_digest(manifest.installer.sha256, actual_sha)
    ):
        raise ManifestValidationError(
            "Манифест desktop-update.json не соответствует собранному установщику."
        )

    checksums = _parse_checksums_file(checksums_path)
    expected_sum = checksums.get(installer_name)
    if expected_sum is None or not hmac.compare_digest(expected_sum, actual_sha):
        raise ManifestValidationError("SHA256SUMS.txt не соответствует собранному установщику.")

    if release_notes_path is not None:
        if not release_notes_path.is_file():
            raise FileNotFoundError(release_notes_path)
        notes_sha = _file_sha256(release_notes_path)
        if manifest.release_notes_sha256 is None or not hmac.compare_digest(
            manifest.release_notes_sha256, notes_sha
        ):
            raise ManifestValidationError(
                "Контрольная сумма release notes в манифесте не совпадает с файлом."
            )

    publisher_verified = False
    if policy.can_trust_updates:
        from chimera.desktop.updater import inspect_authenticode_signature

        inspector = authenticode_inspector or inspect_authenticode_signature
        exe_path = root / "dist" / "Chimera.exe"
        verified_ed25519 = False
        verified_auth = False

        def _verify_auth_binaries() -> None:
            targets = [installer_path]
            if exe_path.is_file():
                targets.insert(0, exe_path)
            for target in targets:
                evidence = inspector(target)
                verify_authenticode_evidence(evidence, policy)

        if policy.require_mode is TrustMode.DETACHED_ED25519:
            if not signature_path.is_file():
                raise PublisherTrustError("Отсутствует файл подписи desktop-update.json.sig.")
            verify_detached_manifest_signature(manifest_bytes, signature_path.read_bytes(), policy)
            verified_ed25519 = True
        elif policy.require_mode is TrustMode.AUTHENTICODE:
            _verify_auth_binaries()
            verified_auth = True
            if signature_path.is_file():
                verify_detached_manifest_signature(
                    manifest_bytes, signature_path.read_bytes(), policy
                )
                verified_ed25519 = True
        elif policy.require_mode is TrustMode.BOTH:
            if not signature_path.is_file():
                raise PublisherTrustError("Отсутствует файл подписи desktop-update.json.sig.")
            verify_detached_manifest_signature(manifest_bytes, signature_path.read_bytes(), policy)
            verified_ed25519 = True
            _verify_auth_binaries()
            verified_auth = True
        else:  # TrustMode.AUTHENTICODE_OR_DETACHED
            if signature_path.is_file():
                verify_detached_manifest_signature(
                    manifest_bytes, signature_path.read_bytes(), policy
                )
                verified_ed25519 = True
            if policy.authenticode_cert_sha256:
                installer_ev = inspector(installer_path)
                if installer_ev.signed or not verified_ed25519:
                    verify_authenticode_evidence(installer_ev, policy)
                    if exe_path.is_file():
                        verify_authenticode_evidence(inspector(exe_path), policy)
                    verified_auth = True
            if not (verified_ed25519 or verified_auth):
                raise PublisherTrustError(
                    "Не найдено действующее подтверждение подлинности издателя."
                )

        publisher_verified = verified_ed25519 or verified_auth

    return {
        "version": ver.canonical,
        "tag": tag,
        "channel": resolved_channel.value,
        "installer": installer_name,
        "size": actual_size,
        "sha256": actual_sha,
        "trust_mode": policy.require_mode.value,
        "publisher_verified": publisher_verified,
        "signature_file": SIGNATURE_FILENAME if signature_path.is_file() else "",
    }


def _resolve_cli_channel(version: str, raw_channel: str) -> UpdateChannel:
    if raw_channel == "auto":
        return infer_channel(version)
    return UpdateChannel(raw_channel)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version-resource", action="store_true")
    parser.add_argument("--build-metadata", action="store_true")
    parser.add_argument("--checksums", action="store_true")
    parser.add_argument("--installer-only", action="store_true")
    parser.add_argument("--check-tag", default=None)
    parser.add_argument("--allow-prerelease", action="store_true")
    parser.add_argument(
        "--channel",
        choices=["auto", *(item.value for item in UpdateChannel)],
        default="auto",
    )
    parser.add_argument("--manifest", action="store_true")
    parser.add_argument("--release-notes-file", type=Path, default=None)
    parser.add_argument("--write-trust-policy", action="store_true")
    parser.add_argument("--authenticode-sha256", action="append", default=[])
    parser.add_argument("--ed25519-key-id", default=None)
    parser.add_argument("--ed25519-public-key-b64", default=None)
    parser.add_argument("--ed25519-private-key-file", type=Path, default=None)
    parser.add_argument(
        "--require-mode",
        choices=[item.value for item in TrustMode],
        default=None,
    )
    parser.add_argument("--allow-pinned-untrusted-root", action="store_true")
    parser.add_argument("--min-version", default=None)
    parser.add_argument("--derive-ed25519-public-key", action="store_true")
    parser.add_argument("--sign-manifest", action="store_true")
    parser.add_argument("--verify-release", action="store_true")
    parser.add_argument("--require-signed", action="store_true")
    parser.add_argument("--policy-file", type=Path, default=None)
    args = parser.parse_args(argv)

    version = read_version()
    if args.derive_ed25519_public_key:
        if args.ed25519_private_key_file is None:
            raise ValueError("--derive-ed25519-public-key requires --ed25519-private-key-file")
        key = load_ed25519_private_key(args.ed25519_private_key_file.read_bytes())
        print(derive_ed25519_public_key_b64(key))
        return 0

    if args.check_tag is not None:
        if args.channel == "auto":
            _, resolved_ch = validate_release_tag_auto(
                version,
                args.check_tag,
                allow_prerelease=args.allow_prerelease,
            )
        else:
            resolved_ch = UpdateChannel(args.channel)
            validate_release_tag(version, args.check_tag, channel=resolved_ch)
        print(f"Tag matches VERSION and channel ({resolved_ch.value}): {args.check_tag}")

    channel = _resolve_cli_channel(version, args.channel)
    if args.write_trust_policy:
        ed_keys: list[tuple[str, str]] = []
        pub_b64 = args.ed25519_public_key_b64
        if not pub_b64 and args.ed25519_private_key_file is not None:
            priv = load_ed25519_private_key(args.ed25519_private_key_file.read_bytes())
            pub_b64 = derive_ed25519_public_key_b64(priv)
        if pub_b64 or args.ed25519_key_id:
            if not pub_b64 or not args.ed25519_key_id:
                raise ValueError("Ed25519 pinning requires both key id and public/private key.")
            ed_keys.append((args.ed25519_key_id, pub_b64))
        mode = TrustMode(args.require_mode) if args.require_mode is not None else None
        policy_out = generate_trust_policy(
            authenticode_certs=args.authenticode_sha256,
            ed25519_public_keys=ed_keys,
            require_mode=mode,
            allow_pinned_untrusted_root=args.allow_pinned_untrusted_root,
            min_version=args.min_version,
            output_path=args.policy_file,
        )
        print(f"Generated trust policy: {policy_out}")
    if args.version_resource:
        path = generate_version_resource(version)
        print(f"Generated version resource: {path}")
    if args.build_metadata:
        payload = generate_build_metadata(version)
        print(json.dumps(payload))
    if args.checksums:
        path = generate_checksums(version, installer_only=args.installer_only)
        print(f"Generated checksums: {path}")
    if args.manifest:
        manifest = generate_release_manifest(
            version,
            channel=channel,
            release_notes_path=args.release_notes_file,
        )
        manifest_path = ROOT / "dist" / "installer" / MANIFEST_FILENAME
        print(f"Generated manifest: {manifest_path} ({manifest.tag}, {manifest.channel.value})")
    if args.sign_manifest:
        if args.ed25519_private_key_file is None or not args.ed25519_key_id:
            raise ValueError(
                "--sign-manifest requires --ed25519-private-key-file and --ed25519-key-id"
            )
        priv = load_ed25519_private_key(args.ed25519_private_key_file.read_bytes())
        sig_path = sign_release_manifest(
            ROOT / "dist" / "installer" / MANIFEST_FILENAME,
            private_key=priv,
            key_id=args.ed25519_key_id,
        )
        print(f"Signed manifest: {sig_path}")
    if args.verify_release:
        summary = verify_release_artifacts(
            version,
            channel=channel,
            policy_path=args.policy_file,
            require_signed=args.require_signed,
            release_notes_path=args.release_notes_file,
        )
        print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
