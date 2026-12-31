(function () {
  'use strict';

  const panel = document.querySelector('[data-desktop-mode-panel]');
  if (!panel) return;

  const modeLabel = panel.querySelector('[data-desktop-mode-label]');
  const serverRow = panel.querySelector('[data-desktop-server-row]');
  const serverUrl = panel.querySelector('[data-desktop-server-url]');
  const changeBtn = panel.querySelector('[data-change-desktop-mode]');
  const statusEl = panel.querySelector('[data-desktop-mode-status]');
  let initialized = false;

  async function initDesktopMode() {
    if (initialized) return;
    const api = window.pywebview && window.pywebview.api;
    if (!api || typeof api.get_client_info !== 'function' || typeof api.open_mode_chooser !== 'function') {
      return;
    }
    initialized = true;
    try {
      const info = await api.get_client_info();
      if (modeLabel) {
        modeLabel.textContent = info.mode_label || 'Работать на этом компьютере';
      }
      if (serverRow && serverUrl) {
        const hasServer = info.mode === 'server' && Boolean(info.server_url);
        serverRow.hidden = !hasServer;
        serverUrl.textContent = hasServer ? info.server_url : '';
      }
      panel.hidden = false;
    } catch {
      panel.hidden = true;
    }
  }

  if (changeBtn) {
    changeBtn.addEventListener('click', async () => {
      const api = window.pywebview && window.pywebview.api;
      if (!api || typeof api.open_mode_chooser !== 'function') return;
      changeBtn.disabled = true;
      if (statusEl) statusEl.textContent = 'Открываем окно выбора режима…';
      try {
        await api.open_mode_chooser();
      } catch {
        if (statusEl) statusEl.textContent = 'Не удалось открыть окно выбора режима.';
        changeBtn.disabled = false;
      }
    });
  }

  window.addEventListener('pywebviewready', initDesktopMode, { once: true });
  initDesktopMode();
})();
