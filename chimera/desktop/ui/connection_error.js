(function () {
  'use strict';

  const root = document.documentElement;
  try {
    const storedTheme = localStorage.getItem('chimera-theme');
    if (storedTheme === 'light' || storedTheme === 'dark' || storedTheme === 'system') {
      root.dataset.theme = storedTheme;
    }
  } catch {
    // Blocked storage keeps the default system theme.
  }

  const titleEl = document.getElementById('error-title');
  const urlEl = document.getElementById('target-url');
  const messageEl = document.getElementById('error-message');
  const hintsEl = document.getElementById('error-hints');
  const retryBtn = document.getElementById('retry-button');
  const changeModeBtn = document.getElementById('change-mode-button');
  const statusEl = document.getElementById('inline-status');

  const retryLabel = retryBtn ? retryBtn.textContent : 'Повторить';
  const changeLabel = changeModeBtn ? changeModeBtn.textContent : 'Изменить режим работы';

  const hasPyWebView = () => Boolean(window.pywebview && window.pywebview.api);

  const client = {
    async getState() {
      if (hasPyWebView()) {
        return window.pywebview.api.get_connection_state();
      }
      const response = await fetch('/api/connection-state', { credentials: 'same-origin' });
      return response.json();
    },
    async retry() {
      if (hasPyWebView()) {
        return window.pywebview.api.retry_connection();
      }
      const response = await fetch('/api/retry', {
        method: 'POST',
        credentials: 'same-origin',
      });
      return response.json();
    },
    async openChooser() {
      if (hasPyWebView()) {
        return window.pywebview.api.open_mode_chooser();
      }
      const response = await fetch('/api/open-chooser', {
        method: 'POST',
        credentials: 'same-origin',
      });
      return response.json();
    },
  };

  function setBusy(button, busy, busyLabel, defaultLabel) {
    if (!button) return;
    button.disabled = busy;
    button.textContent = busy ? busyLabel : defaultLabel;
  }

  function showStatus(message, isError) {
    if (!statusEl) return;
    statusEl.className = isError ? 'inline-status is-error' : 'inline-status';
    statusEl.textContent = message || '';
  }

  function renderHints(hints) {
    if (!hintsEl) return;
    hintsEl.textContent = '';
    if (!Array.isArray(hints)) return;
    hints.forEach((hint) => {
      if (typeof hint !== 'string' || !hint) return;
      const item = document.createElement('li');
      item.textContent = hint;
      hintsEl.appendChild(item);
    });
  }

  async function initialize() {
    try {
      const state = await client.getState();
      if (titleEl && state.title) titleEl.textContent = state.title;
      if (messageEl && state.message) messageEl.textContent = state.message;
      if (urlEl) {
        const hasUrl = Boolean(state.url);
        urlEl.hidden = !hasUrl;
        urlEl.textContent = hasUrl ? state.url : '';
      }
      renderHints(state.hints);
    } catch {
      showStatus('Не удалось загрузить сведения об ошибке. Попробуйте повторить.', true);
    }
  }

  if (retryBtn) {
    retryBtn.addEventListener('click', async () => {
      showStatus('Проверяем соединение…', false);
      setBusy(retryBtn, true, 'Проверяем…', retryLabel);
      try {
        const result = await client.retry();
        if (!result || !result.ok) {
          showStatus(
            (result && result.error) || 'Не удалось восстановить работу. Попробуйте ещё раз.',
            true
          );
          setBusy(retryBtn, false, 'Проверяем…', retryLabel);
          return;
        }
        if (!hasPyWebView() && result.target_url) {
          window.location.assign(result.target_url);
        }
      } catch {
        showStatus('Не удалось выполнить проверку. Попробуйте ещё раз.', true);
        setBusy(retryBtn, false, 'Проверяем…', retryLabel);
      }
    });
  }

  if (changeModeBtn) {
    changeModeBtn.addEventListener('click', async () => {
      setBusy(changeModeBtn, true, 'Открываем…', changeLabel);
      try {
        const result = await client.openChooser();
        if (!hasPyWebView()) {
          window.location.assign((result && result.target_url) || '/');
        }
      } catch {
        showStatus('Не удалось открыть окно выбора режима.', true);
        setBusy(changeModeBtn, false, 'Открываем…', changeLabel);
      }
    });
  }

  if (hasPyWebView()) {
    initialize();
  } else {
    window.addEventListener('pywebviewready', initialize, { once: true });
    window.addEventListener('DOMContentLoaded', () => {
      if (!hasPyWebView()) initialize();
    }, { once: true });
  }
})();
