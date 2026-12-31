"""Синтетические и контрактные тесты установки обновлений и перезапуска (Этап 13)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chimera.desktop import (
    INSTALL_MUTEX_NAME,
    INSTALL_RESULT_FILENAME,
    MANIFEST_FILENAME,
    SIGNATURE_FILENAME,
    TRUSTED_GITHUB_REPOSITORY,
    UNINSTALL_REGISTRY_KEY,
    DesktopUpdateManager,
    InstallGuard,
    InstallOutcome,
    ManifestValidationError,
    PinnedEd25519Key,
    TrustMode,
    TrustPolicy,
    UpdateChannel,
    build_handoff_powershell_script,
    consume_install_result,
    default_unconfigured_trust_policy,
    detect_install_scope,
    install_mutex_name,
    is_install_in_progress,
    launch_installer_after_exit,
    parse_release_manifest,
    serialize_release_manifest,
    sign_manifest_bytes,
    validate_github_release,
    verify_staged_installer_for_install,
)
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.updater import UpdateCandidate
from chimera.desktop.window import run_desktop_client

ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_INSTALLER = b"MZ-stage13-synthetic-installer-" * 2048
SYNTHETIC_SHA256 = hashlib.sha256(SYNTHETIC_INSTALLER).hexdigest()


class _BytesResponse:
    def __init__(self, data: bytes) -> None:
        self._stream = io.BytesIO(data)

    def __enter__(self) -> _BytesResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)


def _signed_release(
    version: str = "0.2.0",
    *,
    channel: str = "stable",
    installer_bytes: bytes = SYNTHETIC_INSTALLER,
) -> tuple[dict[str, Any], bytes, bytes, TrustPolicy, dict[str, bytes]]:
    private_key = Ed25519PrivateKey.generate()
    pinned = PinnedEd25519Key(
        key_id="release-2026-01",
        public_key_bytes=private_key.public_key().public_bytes_raw(),
    )
    policy = TrustPolicy(
        require_mode=TrustMode.DETACHED_ED25519,
        manifest_ed25519_public_keys=(pinned,),
    )
    tag = f"v{version}"
    name = f"Chimera-Setup-{version}.exe"
    sha = hashlib.sha256(installer_bytes).hexdigest()
    base = f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/{tag}"
    manifest = parse_release_manifest(
        {
            "schema_version": 1,
            "product": "Chimera",
            "repository": TRUSTED_GITHUB_REPOSITORY,
            "channel": channel,
            "version": version,
            "tag": tag,
            "published_at": "2026-12-31T12:00:00Z",
            "installer": {
                "name": name,
                "url": f"{base}/{name}",
                "size": len(installer_bytes),
                "sha256": sha,
                "architecture": "x64",
                "format": "inno-setup",
            },
            "migration_head": "0001",
        }
    )
    manifest_bytes = serialize_release_manifest(manifest)
    signature_bytes = sign_manifest_bytes(
        manifest_bytes,
        private_key=private_key,
        key_id="release-2026-01",
    )
    item: dict[str, Any] = {
        "id": 700,
        "tag_name": tag,
        "draft": False,
        "prerelease": channel == "preview",
        "published_at": "2026-12-31T12:00:00Z",
        "html_url": f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/tag/{tag}",
        "body": "Обновление безопасности",
        "assets": [
            {
                "id": 701,
                "name": name,
                "size": len(installer_bytes),
                "digest": f"sha256:{sha}",
                "browser_download_url": f"{base}/{name}",
            },
            {
                "id": 702,
                "name": MANIFEST_FILENAME,
                "size": len(manifest_bytes),
                "browser_download_url": f"{base}/{MANIFEST_FILENAME}",
            },
            {
                "id": 703,
                "name": SIGNATURE_FILENAME,
                "size": len(signature_bytes),
                "browser_download_url": f"{base}/{SIGNATURE_FILENAME}",
            },
        ],
    }
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    routes = {
        api_url: json.dumps([item]).encode("utf-8"),
        f"{base}/{MANIFEST_FILENAME}": manifest_bytes,
        f"{base}/{SIGNATURE_FILENAME}": signature_bytes,
        f"{base}/{name}": installer_bytes,
    }
    return item, manifest_bytes, signature_bytes, policy, routes


def _wait_settled(manager: DesktopUpdateManager, channel: str = "stable") -> dict[str, object]:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        status = manager.get_status(channel)
        if status["state"] not in {"checking", "downloading"}:
            return status
        time.sleep(0.02)
    raise AssertionError(f"Updater timed out: {manager.get_status(channel)}")


# --- Межпроцессная блокировка ---


def test_install_guard_prevents_concurrent_updaters(tmp_path: Path) -> None:
    default_name = install_mutex_name(tmp_path, custom_config_dir=False)
    assert default_name == INSTALL_MUTEX_NAME
    custom_a = install_mutex_name(tmp_path / "a", custom_config_dir=True)
    custom_b = install_mutex_name(tmp_path / "b", custom_config_dir=True)
    assert custom_a.startswith(f"{INSTALL_MUTEX_NAME}-")
    assert custom_a != custom_b

    cfg = tmp_path / "profile"
    assert is_install_in_progress(cfg, custom_config_dir=True) is False
    first = InstallGuard(cfg, custom_config_dir=True)
    second = InstallGuard(cfg, custom_config_dir=True)
    assert first.acquire() is True
    try:
        assert second.acquire() is False
        assert is_install_in_progress(cfg, custom_config_dir=True) is True
    finally:
        second.release()
        first.release()
    assert is_install_in_progress(cfg, custom_config_dir=True) is False


def test_run_desktop_client_postpones_launch_when_install_in_progress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    messages: list[tuple[str, str]] = []
    monkeypatch.setattr("chimera.desktop.window.is_install_in_progress", lambda *_a, **_k: True)
    monkeypatch.setattr(
        "chimera.desktop.window.show_native_info",
        lambda title, msg: messages.append((title, msg)),
    )
    code = run_desktop_client(["--config-dir", str(tmp_path / "cfg")])
    assert code == 0
    assert len(messages) == 1
    assert "установка обновления" in messages[0][1].lower()


# --- Подтверждение, TOCTOU, конкуренция и отказ запуска ---


def test_install_flow_cancel_confirm_success_and_concurrency(tmp_path: Path) -> None:
    _, _, _, policy, routes = _signed_release("0.2.0")
    cfg = tmp_path / "cfg"
    launched: list[tuple[Path, str, str]] = []
    closed = {"count": 0}
    confirm_answers = iter([False, True])

    manager = DesktopUpdateManager(
        config_dir=cfg,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=True,
        confirm_install=lambda _ver: next(confirm_answers),
        install_launcher=lambda path, target, prev: launched.append((path, target, prev)),
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    # Без скачанного файла install() ничего не делает.
    assert manager.install("stable")["state"] == "idle"
    assert not launched

    manager.check("stable")
    assert _wait_settled(manager, "stable")["state"] == "available"
    manager.download("stable")
    done = _wait_settled(manager, "stable")
    assert done["state"] == "downloaded"
    assert done["install_supported"] is True

    # Отмена пользователем оставляет файл готовым к повторной попытке.
    cancelled = manager.install("stable")
    assert cancelled["state"] == "downloaded"
    assert cancelled["ready_for_install"] is True
    assert not launched
    staged = cfg / "updates" / "staging" / "Chimera-Setup-0.2.0.exe"
    assert staged.is_file()

    # Подтверждение запускает handoff и планирует штатное закрытие.
    installing = manager.install("stable")
    assert installing["state"] == "installing"
    assert len(launched) == 1
    assert launched[0] == (staged, "0.2.0", "0.1.0")

    # Пока stable устанавливается, preview не может запускать check/download/install.
    assert manager.check("preview")["state"] == "idle"
    assert manager.download("preview")["state"] == "idle"
    assert manager.install("preview")["state"] == "idle"

    # Таймер штатного закрытия срабатывает.
    deadline = time.monotonic() + 2.0
    while closed["count"] == 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert closed["count"] == 1


def test_install_blocks_tampered_file_and_unsigned_mode(tmp_path: Path) -> None:
    _, _, _, policy, routes = _signed_release("0.2.0")
    cfg = tmp_path / "cfg"
    launched: list[Path] = []
    closed = {"count": 0}
    manager = DesktopUpdateManager(
        config_dir=cfg,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=True,
        confirm_install=lambda _ver: True,
        install_launcher=lambda path, _t, _p: launched.append(path),
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    manager.check("stable")
    assert _wait_settled(manager, "stable")["state"] == "available"
    manager.download("stable")
    assert _wait_settled(manager, "stable")["state"] == "downloaded"

    # Подмена байта после загрузки (TOCTOU).
    staged = cfg / "updates" / "staging" / "Chimera-Setup-0.2.0.exe"
    staged.write_bytes(b"X" + SYNTHETIC_INSTALLER[1:])
    result = manager.install("stable")
    assert result["state"] == "error"
    assert result["ready_for_install"] is False
    assert not staged.exists()
    assert not launched
    assert closed["count"] == 0


def test_verify_staged_installer_rejects_outside_staging_path(tmp_path: Path) -> None:
    item, manifest_bytes, sig_bytes, policy, _ = _signed_release("0.2.0")
    release = validate_github_release(item, channel=UpdateChannel.STABLE)
    candidate = UpdateCandidate(
        channel=UpdateChannel.STABLE,
        release=release,
        manifest_bytes=manifest_bytes,
        signature_bytes=sig_bytes,
    )
    outside = tmp_path / "outside" / "Chimera-Setup-0.2.0.exe"
    outside.parent.mkdir(parents=True)
    outside.write_bytes(SYNTHETIC_INSTALLER)
    with pytest.raises(ManifestValidationError):
        verify_staged_installer_for_install(
            installer_path=outside,
            candidate=candidate,
            current_version="0.1.0",
            config_dir=tmp_path / "cfg",
            policy=policy,
        )
    # Ненастроенная политика также не допускается.
    staging = tmp_path / "cfg" / "updates" / "staging"
    staging.mkdir(parents=True)
    in_staging = staging / "Chimera-Setup-0.2.0.exe"
    in_staging.write_bytes(SYNTHETIC_INSTALLER)
    with pytest.raises(Exception, match="SHA-256"):
        verify_staged_installer_for_install(
            installer_path=in_staging,
            candidate=candidate,
            current_version="0.1.0",
            config_dir=tmp_path / "cfg",
            policy=default_unconfigured_trust_policy(),
        )


def test_install_refuses_when_disallowed_or_launcher_fails(tmp_path: Path) -> None:
    _, _, _, policy, routes = _signed_release("0.2.0")
    cfg = tmp_path / "cfg"
    closed = {"count": 0}
    disallowed = DesktopUpdateManager(
        config_dir=cfg,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=False,
        confirm_install=lambda _ver: True,
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    disallowed.check("stable")
    assert _wait_settled(disallowed, "stable")["state"] == "available"
    disallowed.download("stable")
    assert _wait_settled(disallowed, "stable")["state"] == "downloaded"
    status = disallowed.install("stable")
    assert status["state"] == "downloaded"
    assert "Windows-версии" in str(status["error"])
    assert closed["count"] == 0

    def failing_launcher(_path: Path, _target: str, _prev: str) -> None:
        raise OSError("blocked by policy")

    failing = DesktopUpdateManager(
        config_dir=tmp_path / "cfg2",
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=True,
        confirm_install=lambda _ver: True,
        install_launcher=failing_launcher,
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    failing.check("stable")
    assert _wait_settled(failing, "stable")["state"] == "available"
    failing.download("stable")
    assert _wait_settled(failing, "stable")["state"] == "downloaded"
    err = failing.install("stable")
    assert err["state"] == "error"
    assert closed["count"] == 0


# --- PowerShell handoff-скрипт и scope установки ---


def test_detect_install_scope_matches_chimera_app_id(tmp_path: Path) -> None:
    install_dir = tmp_path / "Programs" / "Chimera"
    exe = install_dir / "Chimera.exe"
    install_dir.mkdir(parents=True)
    exe.write_bytes(b"MZ")

    assert "{D6E9C3B4-7A2F-4E81-9B5E-3C1A8F4D2E60}_is1" in UNINSTALL_REGISTRY_KEY

    def hklm_match(hive: str, _key: str, _val: str) -> str | None:
        return str(install_dir) if hive == "HKLM" else None

    def hkcu_match(hive: str, _key: str, _val: str) -> str | None:
        return str(install_dir) if hive == "HKCU" else None

    assert detect_install_scope(exe, registry_reader=hklm_match) == "/ALLUSERS"
    assert detect_install_scope(exe, registry_reader=hkcu_match) == "/CURRENTUSER"
    assert detect_install_scope(exe, registry_reader=lambda *_a: None) == "/CURRENTUSER"


def test_handoff_script_and_launcher_contract(tmp_path: Path) -> None:
    installer = tmp_path / "O'Brien Тест" / "Chimera-Setup-0.2.0.exe"
    exe = tmp_path / "Programs" / "Chimera" / "Chimera.exe"
    log_path = tmp_path / "cfg" / "logs" / "installer.log"
    result_path = tmp_path / "cfg" / "updates" / INSTALL_RESULT_FILENAME
    script = build_handoff_powershell_script(
        installer_path=installer,
        executable_path=exe,
        log_path=log_path,
        result_path=result_path,
        target_version="0.2.0",
        previous_version="0.1.0",
        scope_switch="/CURRENTUSER",
        mutex_name="ChimeraDesktopInstaller-test",
        wait_pid=1234,
        parent_pid=4321,
        relaunch_args=("--skip-update",),
    )
    for token in (
        "System.Threading.Mutex",
        "WaitOne(0,$false)",
        "ReleaseMutex()",
        "Wait-Process -Id 1234",
        "Wait-Process -Id 4321",
        "/VERYSILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/CURRENTUSER",
        "/CLOSEAPPLICATIONS",
        "/NORESTARTAPPLICATIONS",
        "1223",
        "uac_cancelled",
        "timeout",
        "O''Brien Тест",
        "--skip-update",
    ):
        assert token in script
    # Скрипт не должен удалять пользовательские данные.
    assert "Remove-Item" not in script
    assert "chimera.db" not in script.lower()

    captured: list[tuple[list[str], dict[str, str]]] = []
    old_env_flag = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
    installer.parent.mkdir(parents=True)
    installer.write_bytes(b"MZ")
    launch_installer_after_exit(
        installer,
        config_dir=tmp_path / "cfg",
        target_version="0.2.0",
        previous_version="0.1.0",
        executable_path=exe,
        custom_config_dir=True,
        process_spawner=lambda cmd, env: captured.append((cmd, env)),
    )
    assert os.environ.get("PYINSTALLER_RESET_ENVIRONMENT") == old_env_flag
    assert len(captured) == 1
    cmd, env = captured[0]
    assert "-EncodedCommand" in cmd
    assert env["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
    decoded = base64.b64decode(cmd[-1]).decode("utf-16le")
    assert "Chimera-Setup-0.2.0.exe" in decoded


# --- Чтение install-result.json и сохранность данных ---


def test_consume_install_result_outcomes_and_preserves_profile(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    updates = cfg / "updates"
    staging = updates / "staging"
    staging.mkdir(parents=True)
    # Сторожевые файлы профиля пользователя.
    sentinels = {
        cfg / "chimera.db": b"sqlite-data",
        cfg / "secret_key": b"secret-bytes",
        cfg / "data_encryption.key": b"enc-bytes",
        cfg
        / "client-config.json": b'{"version":1,"mode":"local","server_url":null,"remember":true}',
    }
    for path, content in sentinels.items():
        path.write_bytes(content)
    staged_exe = staging / "Chimera-Setup-0.2.0.exe"
    staged_exe.write_bytes(b"MZ-installed")
    result_path = updates / INSTALL_RESULT_FILENAME

    # 1. Успешное обновление до 0.2.0: удаляется только временный установщик.
    result_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "ok": True,
                "status": "succeeded",
                "exit_code": 0,
                "target_version": "0.2.0",
                "previous_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    res_ok = consume_install_result(cfg, current_version="0.2.0")
    assert res_ok is not None
    assert res_ok.ok is True and res_ok.status is InstallOutcome.SUCCEEDED
    assert res_ok.is_error is False
    assert not result_path.exists()
    assert not staged_exe.exists()
    for path, content in sentinels.items():
        assert path.read_bytes() == content

    # 2. Отмена UAC: старая версия 0.1.0 продолжает работать без ошибки.
    result_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "ok": False,
                "status": "uac_cancelled",
                "exit_code": 1223,
                "target_version": "0.2.0",
                "previous_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    res_uac = consume_install_result(cfg, current_version="0.1.0")
    assert res_uac is not None
    assert res_uac.status is InstallOutcome.UAC_CANCELLED
    assert res_uac.is_error is False
    assert "UAC" in res_uac.message

    # 3. Таймаут освобождения файлов и повреждённый JSON.
    result_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "ok": False,
                "status": "timeout",
                "exit_code": -1,
                "target_version": "0.2.0",
                "previous_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    res_timeout = consume_install_result(cfg, current_version="0.1.0")
    assert res_timeout is not None
    assert res_timeout.status is InstallOutcome.TIMEOUT and res_timeout.is_error is True

    result_path.write_text("{broken", encoding="utf-8")
    res_corrupt = consume_install_result(cfg, current_version="0.1.0")
    assert res_corrupt is not None and res_corrupt.is_error is True
    assert not result_path.exists()
    assert consume_install_result(cfg, current_version="0.1.0") is None


def test_inno_setup_and_ui_install_button_contract(tmp_path: Path) -> None:
    iss = (ROOT / "desktop" / "Chimera.iss").read_text(encoding="utf-8")
    assert "AppMutex=ChimeraDesktopClient" in iss
    assert "skipifsilent" in iss
    assert "[UninstallDelete]" not in iss

    about = (ROOT / "chimera" / "templates" / "about.html").read_text(encoding="utf-8")
    assert about.count("data-install-update") == 2
    assert "Перезапустить и установить" in about

    ctrl = DesktopController(config_dir=tmp_path / "cfg", data_dir=tmp_path / "data")
    api = ModeChooserApi(ctrl)
    assert api.install_update("stable")["state"] == "disabled"


def test_desktop_updater_js_install_transition_in_node() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js не установлен")
    script_path = ROOT / "chimera" / "static" / "js" / "desktop-updater.js"
    harness = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(process.argv[1], 'utf8');

function createEl(tag) {
  const listeners = new Map();
  const children = [];
  const attrs = new Map();
  return {
    tagName: tag.toUpperCase(),
    className: '',
    hidden: false,
    disabled: false,
    value: 0,
    max: 100,
    textContent: '',
    dataset: {},
    children,
    onclick: null,
    parentNode: null,
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    addEventListener(type, fn) { listeners.set(type, fn); },
    appendChild(child) { child.parentNode = this; children.push(child); return child; },
    append(...nodes) { nodes.forEach((n) => this.appendChild(n)); },
    remove() {
      if (this.parentNode) {
        const idx = this.parentNode.children.indexOf(this);
        if (idx >= 0) this.parentNode.children.splice(idx, 1);
      }
    },
    click() {
      if (typeof this.onclick === 'function') this.onclick();
      if (listeners.has('click')) listeners.get('click')();
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) {
      const out = [];
      const matches = (el) => {
        if (!el || !el.tagName) return false;
        if (sel.startsWith('.')) return el.className.split(/\s+/).includes(sel.slice(1));
        const m = /^\[([a-z-]+)(?:="([^"]*)")?\]$/.exec(sel);
        if (m) {
          const [, name, val] = m;
          const dsKey = name.startsWith('data-')
            ? name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())
            : null;
          if (dsKey && dsKey in el.dataset) {
            return val === undefined ? true : el.dataset[dsKey] === val;
          }
        }
        return false;
      };
      const walk = (node) => {
        for (const ch of node.children) {
          if (matches(ch)) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    },
  };
}

const body = createEl('body');
const root = createEl('section'); root.dataset.desktopUpdates = '';
const desktop = createEl('div'); desktop.dataset.desktopOnly = ''; desktop.hidden = true;
const browser = createEl('div'); browser.dataset.browserOnly = '';
for (const ch of ['stable', 'preview']) {
  const card = createEl('section'); card.dataset.updateCard = ch;
  const badge = createEl('span'); badge.dataset.updateBadge = '';
  const current = createEl('strong'); current.dataset.updateCurrent = '';
  const checked = createEl('span'); checked.dataset.updateLastChecked = '';
  const status = createEl('p'); status.dataset.updateStatus = '';
  const notes = createEl('div'); notes.dataset.updateNotes = '';
  const progress = createEl('progress'); progress.dataset.updateProgress = '';
  const checkBtn = createEl('button'); checkBtn.dataset.checkUpdate = '';
  const dlBtn = createEl('button'); dlBtn.dataset.downloadUpdate = '';
  const installBtn = createEl('button'); installBtn.dataset.installUpdate = '';
  const dismissBtn = createEl('button'); dismissBtn.dataset.dismissUpdate = '';
  card.append(
    badge, current, checked, status, notes, progress, checkBtn, dlBtn, installBtn, dismissBtn
  );
  desktop.appendChild(card);
}
root.append(desktop, browser); body.appendChild(root);

const calls = [];
const state = {
  stable: {
    state: 'downloaded', channel: 'stable', current_version: '0.1.0', version: '0.2.0',
    summary: '', notes: '', last_checked_at: '', downloaded: 100, total: 100, percent: 100,
    error: '', dismissed: false, ready_for_install: true, install_supported: true,
  },
  preview: {
    state: 'current', channel: 'preview', current_version: '0.1.0', version: '',
    summary: '', notes: '', last_checked_at: '', downloaded: 0, total: 0, percent: 0,
    error: '', dismissed: false, ready_for_install: false, install_supported: true,
  },
};
const ctx = vm.createContext({
  window: {
    addEventListener() {},
    pywebview: {
      api: {
        async get_update_channels() { return structuredClone(state); },
        async install_update(ch) {
          calls.push(ch);
          state[ch].state = 'installing';
          return structuredClone(state[ch]);
        },
      },
    },
  },
  document: {
    readyState: 'complete',
    body,
    createElement: createEl,
    createTextNode(t) { return { nodeType: 3, textContent: String(t), children: [] }; },
    addEventListener() {},
    querySelector(sel) { return body.querySelector(sel); },
    querySelectorAll(sel) { return body.querySelectorAll(sel); },
  },
  setTimeout() { return 1; },
  clearTimeout() {},
  Date, Number, String, Set,
});
vm.runInContext(source, ctx);

(async () => {
  await new Promise((r) => setImmediate(r));
  const stable = body.querySelector('[data-update-card="stable"]');
  const preview = body.querySelector('[data-update-card="preview"]');
  const installBtn = stable.querySelector('[data-install-update]');
  assert.equal(installBtn.hidden, false);
  assert.equal(installBtn.disabled, false);
  assert.equal(installBtn.textContent, 'Перезапустить и установить');
  installBtn.click();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(calls, ['stable']);
  assert.equal(installBtn.disabled, true);
  assert.equal(installBtn.textContent, 'Установка…');
  assert.equal(preview.querySelector('[data-check-update]').disabled, true);
  console.log('JS_INSTALL_ACCEPTANCE_PASS');
})().catch((err) => { console.error(err); process.exit(1); });
"""
    completed = subprocess.run(  # noqa: S603
        [node, "-e", harness, str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "JS_INSTALL_ACCEPTANCE_PASS" in completed.stdout
