"""Тесты конвейера выпуска Windows Desktop-клиента и dry-run симуляции CI (Этап 14)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import textwrap
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chimera.desktop.update_trust import (
    MANIFEST_FILENAME,
    SIGNATURE_FILENAME,
    TRUSTED_GITHUB_REPOSITORY,
    WINTRUST_SUCCESS,
    AuthenticodeEvidence,
    ManifestValidationError,
    PublisherTrustError,
    TrustMode,
    UpdateChannel,
    VersionFormatError,
    parse_release_manifest,
    parse_trust_policy,
)
from desktop import release_tools

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "windows-release.yml"
BUILD_SCRIPT = ROOT / "build_windows_desktop.ps1"
SIGN_SCRIPT = ROOT / "desktop" / "sign_windows_binary.ps1"
FAKE_CERT_SHA256 = "ab" * 32
FAKE_INSTALLER_BYTES = b"MZ-chimera-stage14-installer-" * 128

# Подменяется только сетевая граница GitHub CLI; PowerShell, хеширование,
# разбор JSON и отказы выполняются точно так же, как в workflow.
FAKE_GH = r"""
import hashlib, json, shutil, sys
from pathlib import Path

args = sys.argv[1:]
root = Path.cwd()
state_path = root / "state.json"
state = json.loads(state_path.read_text(encoding="utf-8"))
mode = state["mode"]
state["calls"].append(args)

def save():
    state_path.write_text(json.dumps(state), encoding="utf-8")

def fail(message):
    save()
    print(message, file=sys.stderr)
    sys.exit(1)

cmd = args[1] if args[0] == "release" else "api"
if cmd != "api":
    assert args[2] == state["tag"]
    assert args[args.index("--repo") + 1] == "UnicornisIT/chimera"
if mode == cmd + "_error":
    fail("simulated " + cmd + " error")

source = root / "dist" / "installer"
remote = root / "remote"
installer = state["installer"]
include_sig = bool(state.get("include_sig"))
asset_names = [installer, "desktop-update.json", "SHA256SUMS.txt"]
if include_sig:
    asset_names.append("desktop-update.json.sig")

def assets():
    result = []
    for i, p in enumerate(sorted(remote.iterdir())):
        item = {
            "name": p.name,
            "size": p.stat().st_size,
            "id": i + 1,
            "downloadCount": int(state.get("downloaded", False)),
            "digest": "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest(),
            "browser_download_url": (
                "https://github.com/UnicornisIT/chimera/releases/download/"
                + state["tag"]
                + "/"
                + p.name
            ),
        }
        result.append(item)
    return result

if cmd == "view":
    state["views"] += 1
    if mode == "lookup_error":
        fail("HTTP 403 forbidden")
    if mode in ("new", "create_error") and state["views"] == 1:
        fail("release not found")
    result = {
        "databaseId": 42,
        "tagName": state["tag"],
        "isDraft": mode != "published",
        "assets": assets(),
    }
    if mode == "wrong_tag":
        result["tagName"] = "v9.9.9"
    if mode == "changed_id" and state["views"] > 1:
        result["databaseId"] = 43
    if mode == "changed_assets" and state.get("downloaded"):
        result["assets"][0]["id"] = 999
    if mode == "cli_without_digest":
        for asset in result["assets"]:
            asset.pop("digest", None)
    print(json.dumps(result))
elif cmd == "create":
    assert "--draft" in args and "--verify-tag" in args
elif cmd == "upload":
    assert "--clobber" in args
    for name in asset_names:
        assert "dist/installer/" + name in args
        shutil.copyfile(source / name, remote / name)
    if mode == "missing_asset":
        (remote / "desktop-update.json").unlink()
    if mode == "extra_exe":
        (remote / "other.exe").write_bytes(b"other")
    if mode == "remote_size":
        (remote / installer).write_bytes(b"short")
elif cmd == "download":
    dest = Path(args[args.index("--dir") + 1])
    assert dest.is_dir() and not (dest / installer).exists()
    for name in asset_names:
        shutil.copyfile(remote / name, dest / name)
    targets = {
        "corrupt_installer": installer,
        "corrupt_metadata": "desktop-update.json",
        "corrupt_sums": "SHA256SUMS.txt",
        "corrupt_signature": "desktop-update.json.sig",
    }
    if mode in targets and (dest / targets[mode]).is_file():
        p = dest / targets[mode]
        content = p.read_bytes()
        p.write_bytes(bytes([content[0] ^ 1]) + content[1:])
    if mode == "download_missing":
        (dest / installer).unlink()
    state["downloaded"] = True
elif cmd == "api":
    assert args == ["api", "repos/UnicornisIT/chimera/releases/42"]
    result = {
        "id": 42,
        "tag_name": state["tag"],
        "draft": mode != "published_during_download",
        "assets": assets(),
    }
    item = next(a for a in result["assets"] if a["name"] == installer)
    if mode == "api_no_digest":
        item.pop("digest", None)
    if mode == "api_wrong_digest":
        item["digest"] = "sha256:" + "0" * 64
    if mode == "api_wrong_url":
        item["browser_download_url"] = "https://example.com/setup.exe"
    if mode == "draft_url":
        item["browser_download_url"] = item["browser_download_url"].replace(
            state["tag"], "untagged-60c7d2dd614974ca77b8"
        )
    if mode == "api_wrong_tag":
        item["browser_download_url"] = item["browser_download_url"].replace(
            state["tag"], "v9.9.9"
        )
    if mode == "api_wrong_repo":
        item["browser_download_url"] = item["browser_download_url"].replace(
            "UnicornisIT/chimera", "other/repository"
        )
    if mode == "api_wrong_filename":
        item["browser_download_url"] += ".other"
    if mode == "api_url_query":
        item["browser_download_url"] += "?redirect=other"
    print(json.dumps(result))
elif cmd == "edit":
    assert state.get("downloaded") and "--draft=false" in args
else:
    fail("Unexpected command")
save()
"""


def _extract_publish_script() -> str:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    stage = workflow.split(
        "      - name: Stage and verify release, then publish to its channel\n", 1
    )[1]
    return textwrap.dedent(stage.split("        run: |\n", 1)[1].split("      - name:", 1)[0])


def _ps_executable() -> str:
    pwsh = shutil.which("pwsh")
    if pwsh:
        return pwsh
    system_root = Path(os.environ.get("SYSTEMROOT") or r"C:\Windows")
    return str(system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def _build_synthetic_release_root(
    root: Path,
    version: str = "0.2.0",
    *,
    notes_text: str | None = None,
    manifest_signer: Ed25519PrivateKey | None = None,
    key_id: str = "chimera-2026-01",
    authenticode_certs: tuple[str, ...] = (),
    require_mode: TrustMode | None = None,
    installer_only: bool = True,
) -> tuple[Path, Path | None]:
    dist_dir = root / "dist"
    installer_dir = dist_dir / "installer"
    installer_dir.mkdir(parents=True, exist_ok=True)
    (root / "VERSION").write_text(f"{version}\n", encoding="utf-8")
    (dist_dir / "Chimera.exe").write_bytes(b"MZ-chimera-exe-" * 64)
    installer = installer_dir / f"Chimera-Setup-{version}.exe"
    installer.write_bytes(FAKE_INSTALLER_BYTES)

    notes_path: Path | None = None
    if notes_text is not None:
        notes_path = root / "docs" / "releases" / f"v{version}.md"
        notes_path.parent.mkdir(parents=True, exist_ok=True)
        notes_path.write_text(notes_text, encoding="utf-8")

    ed_keys: list[tuple[str, str]] = []
    if manifest_signer is not None:
        ed_keys.append((key_id, release_tools.derive_ed25519_public_key_b64(manifest_signer)))
    release_tools.generate_trust_policy(
        authenticode_certs=authenticode_certs,
        ed25519_public_keys=ed_keys,
        require_mode=require_mode,
        output_path=root / "build" / "trusted_update.json",
    )
    release_tools.generate_checksums(version, root=root, installer_only=installer_only)
    release_tools.generate_release_manifest(
        version,
        release_notes_path=notes_path,
        head="0001",
        root=root,
    )
    if manifest_signer is not None:
        release_tools.sign_release_manifest(
            installer_dir / MANIFEST_FILENAME,
            private_key=manifest_signer,
            key_id=key_id,
        )
    return installer, notes_path


# --- release_tools.py ---


def test_validate_release_tag_auto_channels_and_rejections() -> None:
    ver, ch = release_tools.validate_release_tag_auto("0.2.0", "v0.2.0")
    assert ver.canonical == "0.2.0" and ch is UpdateChannel.STABLE

    with pytest.raises(VersionFormatError):
        release_tools.validate_release_tag_auto("0.2.0-rc.1", "v0.2.0-rc.1")

    pver, pch = release_tools.validate_release_tag_auto(
        "0.2.0-rc.1", "v0.2.0-rc.1", allow_prerelease=True
    )
    assert pver.canonical == "0.2.0-rc.1" and pch is UpdateChannel.PREVIEW

    with pytest.raises(VersionFormatError):
        release_tools.validate_release_tag_auto("0.2.0", "v0.2.1")

    with pytest.raises(VersionFormatError):
        release_tools.validate_release_tag_auto(
            "0.2.0+build.1", "v0.2.0+build.1", allow_prerelease=True
        )


def test_generate_trust_policy_and_key_loaders(tmp_path: Path) -> None:
    unconf_path = release_tools.generate_trust_policy(output_path=tmp_path / "unconf.json")
    unconf = parse_trust_policy(unconf_path.read_bytes())
    assert unconf.require_mode is TrustMode.UNCONFIGURED
    assert unconf.can_trust_updates is False
    assert "allow_unsigned_updates" not in unconf_path.read_text(encoding="utf-8")

    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_b64 = release_tools.derive_ed25519_public_key_b64(priv)
    assert (
        release_tools.derive_ed25519_public_key_b64(release_tools.load_ed25519_private_key(pem))
        == pub_b64
    )
    assert (
        release_tools.derive_ed25519_public_key_b64(
            release_tools.load_ed25519_private_key(base64.b64encode(raw))
        )
        == pub_b64
    )
    assert (
        release_tools.derive_ed25519_public_key_b64(
            release_tools.load_ed25519_private_key(raw.hex())
        )
        == pub_b64
    )

    both_path = release_tools.generate_trust_policy(
        authenticode_certs=(FAKE_CERT_SHA256,),
        ed25519_public_keys=(("chimera-2026-01", pub_b64),),
        output_path=tmp_path / "both.json",
    )
    both = parse_trust_policy(both_path.read_bytes())
    assert both.require_mode is TrustMode.BOTH
    assert both.can_trust_updates is True

    with pytest.raises(PublisherTrustError):
        release_tools.load_ed25519_private_key(b"not-a-valid-key")


def test_verify_release_artifacts_modes_and_tampering(tmp_path: Path) -> None:
    # 1. Unconfigured succeeds without --require-signed, fails with --require-signed.
    root_unconf = tmp_path / "unconf"
    _, notes_path = _build_synthetic_release_root(
        root_unconf, "0.2.0", notes_text="# Chimera 0.2.0\n\nИзменения.\n"
    )
    summary = release_tools.verify_release_artifacts(
        "0.2.0", root=root_unconf, release_notes_path=notes_path
    )
    assert summary["trust_mode"] == "unconfigured"
    assert summary["publisher_verified"] is False
    assert summary["channel"] == "stable"
    sums_lines = (
        (root_unconf / "dist" / "installer" / "SHA256SUMS.txt").read_text("ascii").splitlines()
    )
    assert len(sums_lines) == 1 and sums_lines[0].endswith("  Chimera-Setup-0.2.0.exe")
    manifest = parse_release_manifest(
        (root_unconf / "dist" / "installer" / MANIFEST_FILENAME).read_bytes()
    )
    assert notes_path is not None
    assert manifest.release_notes_sha256 == hashlib.sha256(notes_path.read_bytes()).hexdigest()

    with pytest.raises(PublisherTrustError):
        release_tools.verify_release_artifacts("0.2.0", root=root_unconf, require_signed=True)

    # 2. Detached Ed25519 verified and rejects tampered manifest / signature / notes.
    priv = Ed25519PrivateKey.generate()
    root_ed = tmp_path / "ed"
    _, ed_notes = _build_synthetic_release_root(
        root_ed, "0.2.0-beta.1", notes_text="# Preview\n", manifest_signer=priv
    )
    ed_summary = release_tools.verify_release_artifacts(
        "0.2.0-beta.1", root=root_ed, require_signed=True, release_notes_path=ed_notes
    )
    assert ed_summary["channel"] == "preview"
    assert ed_summary["publisher_verified"] is True
    assert ed_summary["signature_file"] == SIGNATURE_FILENAME

    assert ed_notes is not None
    ed_notes.write_text("# Tampered\n", encoding="utf-8")
    with pytest.raises(ManifestValidationError):
        release_tools.verify_release_artifacts(
            "0.2.0-beta.1", root=root_ed, require_signed=True, release_notes_path=ed_notes
        )

    sig_path = root_ed / "dist" / "installer" / SIGNATURE_FILENAME
    orig_sig = sig_path.read_bytes()
    sig_path.write_bytes(orig_sig[:-1] + b" ")
    sig_data = json.loads(orig_sig.decode("utf-8"))
    sig_data["manifest_sha256"] = "0" * 64
    sig_path.write_text(json.dumps(sig_data), encoding="utf-8")
    with pytest.raises(PublisherTrustError):
        release_tools.verify_release_artifacts("0.2.0-beta.1", root=root_ed, require_signed=True)

    # 3. Both mode verifies Authenticode + Ed25519.
    root_both = tmp_path / "both"
    _build_synthetic_release_root(
        root_both,
        "0.3.0",
        manifest_signer=priv,
        authenticode_certs=(FAKE_CERT_SHA256,),
    )
    good_ev = AuthenticodeEvidence(
        signed=True,
        signer_cert_sha256=FAKE_CERT_SHA256,
        win_verify_trust_status=WINTRUST_SUCCESS,
        timestamped=True,
    )
    both_summary = release_tools.verify_release_artifacts(
        "0.3.0",
        root=root_both,
        require_signed=True,
        authenticode_inspector=lambda _p: good_ev,
    )
    assert both_summary["publisher_verified"] is True
    assert both_summary["trust_mode"] == "both"

    wrong_ev = AuthenticodeEvidence(
        signed=True,
        signer_cert_sha256="cd" * 32,
        win_verify_trust_status=WINTRUST_SUCCESS,
    )
    with pytest.raises(PublisherTrustError):
        release_tools.verify_release_artifacts(
            "0.3.0",
            root=root_both,
            require_signed=True,
            authenticode_inspector=lambda _p: wrong_ev,
        )

    # 4. Tampered installer fails integrity check.
    inst = root_both / "dist" / "installer" / "Chimera-Setup-0.3.0.exe"
    inst.write_bytes(b"MZ-tampered")
    with pytest.raises(ManifestValidationError):
        release_tools.verify_release_artifacts(
            "0.3.0", root=root_both, authenticode_inspector=lambda _p: good_ev
        )


def test_release_tools_cli_derive_and_write_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    priv = Ed25519PrivateKey.generate()
    key_file = tmp_path / "ed25519.key"
    key_file.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    code = release_tools.main(
        ["--derive-ed25519-public-key", "--ed25519-private-key-file", str(key_file)]
    )
    assert code == 0
    pub_out = capsys.readouterr().out.strip()
    assert pub_out == release_tools.derive_ed25519_public_key_b64(priv)

    policy_file = tmp_path / "trusted_update.json"
    code = release_tools.main(
        [
            "--write-trust-policy",
            "--ed25519-key-id",
            "chimera-cli-1",
            "--ed25519-private-key-file",
            str(key_file),
            "--policy-file",
            str(policy_file),
        ]
    )
    assert code == 0
    parsed = parse_trust_policy(policy_file.read_bytes())
    assert parsed.require_mode is TrustMode.DETACHED_ED25519
    assert parsed.manifest_ed25519_public_keys[0].key_id == "chimera-cli-1"


# --- Статический контракт workflow, скриптов и документации ---


def test_windows_release_workflow_static_contract() -> None:
    raw = WORKFLOW.read_text(encoding="utf-8")
    assert "manticore" not in raw.lower()
    assert TRUSTED_GITHUB_REPOSITORY in raw
    assert "Chimera-Setup-" in raw
    assert "Assert-Draft" in raw
    assert "--draft --verify-tag" in raw
    assert "ConvertFrom-Json -AsHashtable" not in raw

    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)
    # PyYAML 1.1 interprets bare `on` as boolean True.
    triggers = parsed.get("on", parsed.get(True))
    assert "push" in triggers and triggers["push"]["tags"] == ["v*.*.*"]
    dispatch_inputs = triggers["workflow_dispatch"]["inputs"]
    assert dispatch_inputs["release_tag"]["required"] is False
    assert dispatch_inputs["release_tag"]["default"] == ""
    assert dispatch_inputs["dry_run"]["default"] is True
    assert "release_tag is required when dry_run is false" in raw

    job = parsed["jobs"]["build-release"]
    steps = job["steps"]
    checkout = next(s for s in steps if s.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False

    publish = next(
        s for s in steps if s.get("name") == "Stage and verify release, then publish to its channel"
    )
    assert "dry_run" in publish["if"]

    cleanup = next(s for s in steps if s.get("name") == "Remove signing material")
    assert cleanup["if"] == "always()"
    assert "ED25519_KEY_PATH" in cleanup["run"]
    assert "CERTIFICATE_PATH" in cleanup["run"]

    docs_text = (ROOT / "docs" / "desktop-updates.md").read_text(encoding="utf-8")
    assert "UnicornisIT/chimera" in docs_text
    assert "Manticore" not in docs_text
    assert "Manual Release Checklist" in docs_text
    assert "Ed25519" in docs_text
    assert "Authenticode" in docs_text


# --- Живой парсинг и dry-run симуляция PowerShell ---


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell required")
def test_release_scripts_parse_cleanly_in_powershell(tmp_path: Path) -> None:
    ps = _ps_executable()
    publish_file = tmp_path / "windows-release-publish.ps1"
    publish_file.write_text(_extract_publish_script(), encoding="utf-8")
    targets = {
        "build_windows_desktop.ps1": BUILD_SCRIPT,
        "sign_windows_binary.ps1": SIGN_SCRIPT,
        "windows-release-publish": publish_file,
    }
    for name, path in targets.items():
        literal = str(path).replace("'", "''")
        checker = (
            "$t = $null; $e = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile("
            f"'{literal}', [ref]$t, [ref]$e); "
            "Write-Output ('PARSE_ERRORS=' + $e.Count); "
            "foreach ($err in $e) { Write-Output ($err.Extent.Text + ' => ' + $err.Message) }"
        )
        completed = subprocess.run(  # noqa: S603
            [
                ps,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                base64.b64encode(checker.encode("utf-16le")).decode("ascii"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert completed.returncode == 0, f"{name}: {completed.stderr or completed.stdout}"
        assert "PARSE_ERRORS=0" in completed.stdout, f"{name}: {completed.stdout}"


@pytest.mark.skipif(
    sys.platform != "win32" or os.environ.get("CHIMERA_SKIP_RELEASE_WORKFLOW_TESTS") == "1",
    reason="Windows PowerShell dry-run release simulation",
)
class TestReleasePublishingSimulations:
    @classmethod
    def setup_class(cls) -> None:
        cls.ps = _ps_executable()
        cls.script = _extract_publish_script()

    def _run_release(
        self,
        tmp_root: Path,
        *,
        mode: str = "reuse",
        version: str = "0.2.0-alpha",
        include_sig: bool = False,
        notes_text: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
        root = tmp_root
        assets = root / "dist" / "installer"
        assets.mkdir(parents=True, exist_ok=True)
        (root / "remote").mkdir(exist_ok=True)
        (root / "remote" / "notes.txt").write_text("preserve unrelated assets", encoding="utf-8")

        channel = "preview" if "-" in version else "stable"
        installer = f"Chimera-Setup-{version}.exe"
        content = b"MZ-chimera-release-sim-installer"
        digest = hashlib.sha256(content).hexdigest()
        (assets / installer).write_bytes(content)

        metadata = {
            "schema_version": 1,
            "product": "Chimera",
            "repository": TRUSTED_GITHUB_REPOSITORY,
            "channel": channel,
            "version": version,
            "tag": f"v{version}",
            "published_at": "2026-12-31T12:00:00Z",
            "installer": {
                "name": installer,
                "url": (
                    f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}"
                    f"/releases/download/v{version}/{installer}"
                ),
                "size": len(content),
                "sha256": digest,
                "architecture": "x64",
                "format": "inno-setup",
            },
            "migration_head": "0001",
        }
        if mode == "local_metadata":
            metadata["tag"] = "v9.9.9"
        if mode == "local_hash":
            metadata["installer"]["sha256"] = "0" * 64  # type: ignore[index]
        (assets / "desktop-update.json").write_text(json.dumps(metadata), encoding="utf-8")
        (assets / "SHA256SUMS.txt").write_text(
            f"{digest}  {installer}\n" if mode != "local_sums" else "wrong\n",
            encoding="ascii",
        )
        if include_sig:
            (assets / SIGNATURE_FILENAME).write_text('{"sig":"placeholder"}\n', encoding="utf-8")
        (root / "VERSION").write_text(version, encoding="utf-8")
        if notes_text is not None:
            notes_path = root / "docs" / "releases" / f"v{version}.md"
            notes_path.parent.mkdir(parents=True, exist_ok=True)
            notes_path.write_text(notes_text, encoding="utf-8")

        (root / "state.json").write_text(
            json.dumps(
                {
                    "mode": mode,
                    "tag": f"v{version}",
                    "installer": installer,
                    "include_sig": include_sig,
                    "calls": [],
                    "views": 0,
                }
            ),
            encoding="utf-8",
        )
        (root / "fake_gh.py").write_text(FAKE_GH, encoding="utf-8")
        # В PowerShell 5.1 перехват stderr с 2>$file при $ErrorActionPreference='Stop'
        # требует проброса вывода через cmd /c, как у нативного gh.exe.
        shim = root / "gh.cmd"
        shim.write_text(
            f'@echo off\r\n"{sys.executable}" "{root / "fake_gh.py"}" %*\r\n'
            "exit /b %ERRORLEVEL%\r\n",
            encoding="ascii",
        )
        wrapper = f"function gh {{ & '{shim}' @args }}\n"
        (root / "publish.ps1").write_text(wrapper + self.script, encoding="utf-8")

        env = dict(
            os.environ,
            GH_REPO=TRUSTED_GITHUB_REPOSITORY,
            RELEASE_TAG=f"v{version}",
            RUNNER_TEMP=str(root),
            PYTHONUTF8="1",
        )
        result = subprocess.run(  # noqa: S603
            [
                self.ps,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(root / "publish.ps1"),
            ],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        state = json.loads((root / "state.json").read_text(encoding="utf-8"))
        assert (root / "remote" / "notes.txt").read_text(encoding="utf-8") == (
            "preserve unrelated assets"
        )
        return result, state["calls"]

    def _run_cases(
        self,
        tmp_path: Path,
        cases: list[tuple[str, str, bool]],
    ) -> dict[tuple[str, str, bool], tuple[subprocess.CompletedProcess[str], list[list[str]]]]:
        results: dict[
            tuple[str, str, bool],
            tuple[subprocess.CompletedProcess[str], list[list[str]]],
        ] = {}
        with ThreadPoolExecutor(max_workers=min(4, len(cases))) as executor:
            pending = {}
            for idx, (mode, version, include_sig) in enumerate(cases):
                case_dir = tmp_path / f"case_{idx}_{mode}"
                case_dir.mkdir(parents=True, exist_ok=True)
                pending[
                    executor.submit(
                        self._run_release,
                        case_dir,
                        mode=mode,
                        version=version,
                        include_sig=include_sig,
                    )
                ] = (mode, version, include_sig)
            for future in as_completed(pending):
                key = pending[future]
                results[key] = future.result()
        return results

    def test_create_and_reuse_drafts_in_all_channels(self, tmp_path: Path) -> None:
        cases = [
            ("new", "0.2.0-alpha", False),
            ("new", "0.2.0", True),
            ("reuse", "0.2.0-beta", True),
            ("reuse", "0.2.0-rc.1", False),
            ("reuse", "0.2.0", False),
            ("cli_without_digest", "0.2.0-alpha", False),
            ("draft_url", "0.2.0-alpha", True),
        ]
        for (mode, version, include_sig), (result, calls) in self._run_cases(
            tmp_path, cases
        ).items():
            assert result.returncode == 0, f"{mode}/{version}: {result.stdout}\n{result.stderr}"
            assert "Draft verification: PASS" in result.stdout
            assert "Release publish: PASS" in result.stdout
            assert sum(c[:2] == ["release", "create"] for c in calls) == int(mode == "new")
            if include_sig:
                upload_call = next(c for c in calls if c[:2] == ["release", "upload"])
                assert "dist/installer/desktop-update.json.sig" in upload_call
            assert calls[-1][:2] == ["release", "edit"]
            assert ("--latest=false" if "-" in version else "--latest") in calls[-1]
            assert ("--prerelease" if "-" in version else "--prerelease=false") in calls[-1]

    def test_failures_never_publish(self, tmp_path: Path) -> None:
        modes = [
            "published",
            "wrong_tag",
            "changed_id",
            "lookup_error",
            "create_error",
            "upload_error",
            "view_error",
            "download_error",
            "api_error",
            "missing_asset",
            "extra_exe",
            "remote_size",
            "corrupt_installer",
            "corrupt_metadata",
            "corrupt_sums",
            "corrupt_signature",
            "download_missing",
            "api_no_digest",
            "api_wrong_digest",
            "api_wrong_url",
            "api_wrong_tag",
            "api_wrong_repo",
            "api_wrong_filename",
            "api_url_query",
            "published_during_download",
            "changed_assets",
            "local_metadata",
            "local_hash",
            "local_sums",
        ]
        cases = [(mode, "0.2.0-alpha", mode == "corrupt_signature") for mode in modes]
        for (mode, _version, _sig), (result, calls) in self._run_cases(tmp_path, cases).items():
            assert result.returncode != 0, f"{mode} unexpectedly passed:\n{result.stdout}"
            assert not any(c[:2] == ["release", "edit"] for c in calls), mode
            if mode in {
                "published",
                "wrong_tag",
                "changed_id",
                "lookup_error",
                "view_error",
                "local_metadata",
                "local_hash",
                "local_sums",
            }:
                assert not any(c[0] == "release" and c[1] in ("upload", "create") for c in calls), (
                    mode
                )

    def test_publish_error_is_not_reported_as_success(self, tmp_path: Path) -> None:
        result, calls = self._run_release(tmp_path / "edit_err", mode="edit_error", version="0.2.0")
        assert result.returncode != 0
        assert calls[-1][:2] == ["release", "edit"]
        assert "Release publish: PASS" not in result.stdout

    def test_create_uses_release_notes_file_when_present(self, tmp_path: Path) -> None:
        result, calls = self._run_release(
            tmp_path / "with_notes",
            mode="new",
            version="0.2.0",
            notes_text="# Chimera v0.2.0\n\nИзменения.\n",
        )
        assert result.returncode == 0, result.stdout + result.stderr
        create_call = next(c for c in calls if c[:2] == ["release", "create"])
        assert create_call[create_call.index("--title") + 1] == "Release v0.2.0"
        assert create_call[create_call.index("--notes-file") + 1] == "docs/releases/v0.2.0.md"
        assert "--generate-notes" not in create_call

        fb_result, fb_calls = self._run_release(tmp_path / "no_notes", mode="new", version="0.2.0")
        assert fb_result.returncode == 0, fb_result.stdout + fb_result.stderr
        fb_create = next(c for c in fb_calls if c[:2] == ["release", "create"])
        assert "--generate-notes" in fb_create
        assert fb_create[fb_create.index("--title") + 1] == "v0.2.0"
        assert "--notes-file" not in fb_create
