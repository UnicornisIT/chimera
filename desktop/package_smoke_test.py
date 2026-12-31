"""Smoke-проверка собранного Windows EXE и установщика Chimera без Python в PATH."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _scrubbed_env() -> dict[str, str]:
    system_root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
    minimal_path = os.pathsep.join(
        [
            os.path.join(system_root, "System32"),
            system_root,
        ]
    )
    env: dict[str, str] = {}
    for key in ("SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    env["PATH"] = minimal_path
    return env


def _run_exe(executable: Path, *args: str, timeout: int = 90) -> int:
    completed = subprocess.run(  # noqa: S603
        [str(executable), *args],
        env=_scrubbed_env(),
        cwd=str(executable.parent),
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        check=False,
    )
    return int(completed.returncode)


def _read_json(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict):
        raise RuntimeError(f"Expected JSON object in {path}")
    return payload


def _verify_installer(installer: Path, checksums: Path | None) -> None:
    if not installer.is_file():
        raise FileNotFoundError(installer)
    header = installer.read_bytes()[:2]
    if header != b"MZ":
        raise RuntimeError(f"Installer does not start with PE/MZ header: {installer}")
    size = installer.stat().st_size
    if size < 1_000_000:
        raise RuntimeError(f"Installer looks unexpectedly small ({size} bytes): {installer}")
    digest = _sha256(installer)
    if checksums is not None:
        if not checksums.is_file():
            raise FileNotFoundError(checksums)
        entries = {}
        for line in checksums.read_text(encoding="ascii").splitlines():
            line = line.strip()
            if not line:
                continue
            expected_hash, name = line.split(None, 1)
            entries[name.strip()] = expected_hash.lower()
        expected = entries.get(installer.name)
        if expected != digest:
            raise RuntimeError(
                f"Checksum mismatch for {installer.name}: expected {expected}, got {digest}"
            )
    print(f"INSTALLER PE & CHECKSUM: PASS ({installer.name}, {size} bytes, sha256={digest})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", required=True, type=Path)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--installer", type=Path, default=None)
    parser.add_argument("--checksums", type=Path, default=None)
    args = parser.parse_args(argv)

    executable = args.executable.resolve()
    if not executable.is_file():
        raise FileNotFoundError(executable)

    with tempfile.TemporaryDirectory(prefix="chimera-desktop-smoke-") as temp_dir:
        root = Path(temp_dir)
        build_info_file = root / "build-info.json"
        code = _run_exe(executable, "--build-info-file", str(build_info_file))
        if code != 0:
            raise RuntimeError(f"--build-info-file failed with exit code {code}")
        build_info = _read_json(build_info_file)
        if build_info.get("version") != args.expected_version:
            raise RuntimeError(f"Version mismatch: {build_info!r}")
        if build_info.get("commit") != args.expected_commit:
            raise RuntimeError(f"Commit mismatch: {build_info!r}")
        if not build_info.get("frozen"):
            raise RuntimeError(f"Expected frozen=true in packaged EXE: {build_info!r}")
        resources = build_info.get("resources")
        if not isinstance(resources, dict) or not resources.get("ok"):
            raise RuntimeError(f"Bundled resources check failed: {resources!r}")
        print(
            f"PACKAGED BUILD INFO: PASS (version={build_info['version']}, "
            f"head={build_info['migration_head']}, commit={build_info['commit']})"
        )

        smoke_dir = root / "smoke"
        smoke_result_file = root / "smoke-result.json"
        code = _run_exe(
            executable,
            "--smoke-test-dir",
            str(smoke_dir),
            "--smoke-result-file",
            str(smoke_result_file),
            timeout=120,
        )
        smoke_result = _read_json(smoke_result_file)
        if code != 0 or not smoke_result.get("ok"):
            raise RuntimeError(f"Packaged smoke test failed (code={code}): {smoke_result!r}")
        print(
            f"PACKAGED SMOKE TEST: PASS ({json.dumps(smoke_result['checks'], ensure_ascii=False)})"
        )

    if args.installer is not None:
        _verify_installer(args.installer.resolve(), args.checksums)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
