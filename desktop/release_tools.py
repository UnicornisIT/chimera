"""Утилиты сборки Windows Desktop-клиента Chimera: версия, метаданные и SHA-256."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from alembic.script import ScriptDirectory  # noqa: E402

from chimera.core.migrations import alembic_config  # noqa: E402
from chimera.desktop.update_trust import (  # noqa: E402
    MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    TRUSTED_GITHUB_HOST,
    TRUSTED_GITHUB_REPOSITORY,
    TRUSTED_PRODUCT,
    InstallerArtifact,
    ReleaseManifest,
    SemVer,
    UpdateChannel,
    expected_installer_name,
    expected_release_tag,
    parse_release_manifest,
    parse_semver,
    serialize_release_manifest,
    validate_tag_for_version,
)


def read_version(root: Path = ROOT) -> str:
    raw = (root / "VERSION").read_text(encoding="utf-8-sig").strip()
    return parse_semver(raw, allow_v_prefix=False).canonical


def validate_release_tag(version: str, tag: str, *, channel: UpdateChannel) -> SemVer:
    return validate_tag_for_version(version, tag, channel=channel)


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
    from typing import Any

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


def _file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def generate_checksums(version: str, *, root: Path = ROOT) -> Path:
    candidates = [
        root / "dist" / "Chimera.exe",
        root / "dist" / "installer" / f"Chimera-Setup-{version}.exe",
    ]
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
    channel: UpdateChannel,
    installer_path: Path | None = None,
    published_at: datetime | None = None,
    head: str | None = None,
    output_path: Path | None = None,
    root: Path = ROOT,
) -> ReleaseManifest:
    ver = parse_semver(version, allow_v_prefix=False, allow_build_metadata=False)
    tag = expected_release_tag(ver)
    validate_tag_for_version(ver, tag, channel=channel)
    installer_name = expected_installer_name(ver)
    artifact = installer_path or (root / "dist" / "installer" / installer_name)
    if not artifact.is_file():
        raise FileNotFoundError(artifact)
    if artifact.name != installer_name:
        raise ValueError(f"Expected installer named {installer_name!r}, got {artifact.name!r}.")

    timestamp = (published_at or datetime.now(UTC)).astimezone(UTC)
    url = f"https://{TRUSTED_GITHUB_HOST}/{TRUSTED_GITHUB_REPOSITORY}/releases/download/{tag}/{installer_name}"
    manifest = ReleaseManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        product=TRUSTED_PRODUCT,
        repository=TRUSTED_GITHUB_REPOSITORY,
        channel=channel,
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
    )
    serialized = serialize_release_manifest(manifest)
    parsed = parse_release_manifest(serialized)
    target = output_path or (root / "dist" / "installer" / MANIFEST_FILENAME)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(serialized)
    return parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version-resource", action="store_true")
    parser.add_argument("--build-metadata", action="store_true")
    parser.add_argument("--checksums", action="store_true")
    parser.add_argument("--check-tag", default=None)
    parser.add_argument(
        "--channel",
        choices=[item.value for item in UpdateChannel],
        default=UpdateChannel.STABLE.value,
    )
    parser.add_argument("--manifest", action="store_true")
    args = parser.parse_args(argv)

    version = read_version()
    channel = UpdateChannel(args.channel)
    if args.check_tag is not None:
        validate_release_tag(version, args.check_tag, channel=channel)
        print(f"Tag matches VERSION and channel ({channel.value}): {args.check_tag}")
    if args.version_resource:
        path = generate_version_resource(version)
        print(f"Generated version resource: {path}")
    if args.build_metadata:
        payload = generate_build_metadata(version)
        print(json.dumps(payload))
    if args.checksums:
        path = generate_checksums(version)
        print(f"Generated checksums: {path}")
    if args.manifest:
        manifest = generate_release_manifest(version, channel=channel)
        manifest_path = ROOT / "dist" / "installer" / MANIFEST_FILENAME
        print(f"Generated manifest: {manifest_path} ({manifest.tag})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
