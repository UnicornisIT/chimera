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
  const cancelBtn = document.getElementById('cancel-button');
  const helpBtn = document.getElementById('help-button');
  const recoveryHelpEl = document.getElementById('recovery-help');
  const recoveryHelpTitleEl = document.getElementById('recovery-help-title');
  const recoveryHelpStepsEl = document.getElementById('recovery-help-steps');
  const statusEl = document.getElementById('inline-status');

  const retryLabel = retryBtn ? retryBtn.textContent : 'Повторить';
  const changeLabel = changeModeBtn ? changeModeBtn.textContent : 'Изменить режим работы';
  const cancelIdleLabel = cancelBtn ? cancelBtn.textContent : 'Закрыть';
  const defaultHelpSteps = [
    'Проверьте подключение к сети или закройте другие запущенные окна приложения.',
    'Нажмите «Повторить», чтобы снова проверить доступность.',
    'Если проблема сохраняется, обратитесь к администратору без передачи паролей и ключей.',
  ];
  let isRetrying = false;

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
    async cancelConnection() {
      if (hasPyWebView() && typeof window.pywebview.api.cancel_connection === 'function') {
        return window.pywebview.api.cancel_connection();
      }
      const response = await fetch('/api/cancel-connection', {
        method: 'POST',
        credentials: 'same-origin',
      });
      return response.json();
    },
    async cancel() {
      if (hasPyWebView()) {
        return window.pywebview.api.cancel();
      }
      const response = await fetch('/api/cancel', {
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

  function renderHelp(title, steps) {
    if (recoveryHelpTitleEl && title) {
      recoveryHelpTitleEl.textContent = title;
    }
    if (!recoveryHelpStepsEl) return;
    recoveryHelpStepsEl.textContent = '';
    const items = Array.isArray(steps) && steps.length > 0 ? steps : defaultHelpSteps;
    items.forEach((step) => {
      if (typeof step !== 'string' || !step) return;
      const item = document.createElement('li');
      item.textContent = step;
      recoveryHelpStepsEl.appendChild(item);
    });
  }

  async function initialize() {
    renderHelp('', defaultHelpSteps);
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
      renderHelp(state.help_title || '', state.help_steps);
    } catch {
      showStatus('Не удалось загрузить сведения об ошибке. Попробуйте повторить.', true);
    }
  }

  function setRetrying(retrying) {
    isRetrying = retrying;
    setBusy(retryBtn, retrying, 'Проверяем…', retryLabel);
    if (cancelBtn) {
      cancelBtn.textContent = retrying ? 'Отменить' : cancelIdleLabel;
    }
  }

  if (retryBtn) {
    retryBtn.addEventListener('click', async () => {
      showStatus('Проверяем соединение…', false);
      setRetrying(true);
      try {
        const result = await client.retry();
        if (!result || !result.ok) {
          showStatus(
            (result && result.error) || 'Не удалось восстановить работу. Попробуйте ещё раз.',
            !result || !result.cancelled
          );
          setRetrying(false);
          return;
        }
        if (!hasPyWebView() && result.target_url) {
          window.location.assign(result.target_url);
        }
      } catch {
        showStatus('Не удалось выполнить проверку. Попробуйте ещё раз.', true);
        setRetrying(false);
      }
    });
  }

  if (cancelBtn) {
    cancelBtn.addEventListener('click', async () => {
      if (isRetrying) {
        try {
          await client.cancelConnection();
        } catch {
          // Local reset proceeds even if the bridge call failed.
        }
        setRetrying(false);
        showStatus('Подключение отменено.', false);
        return;
      }
      try {
        const result = await client.cancel();
        if (!hasPyWebView() && result && result.target_url) {
          window.location.assign(result.target_url);
        }
      } catch {
        showStatus('Не удалось закрыть окно.', true);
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

  if (helpBtn && recoveryHelpEl) {
    helpBtn.addEventListener('click', () => {
      const willOpen = recoveryHelpEl.hidden;
      recoveryHelpEl.hidden = !willOpen;
      helpBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      helpBtn.textContent = willOpen ? 'Скрыть справку' : 'Открыть справку';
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
