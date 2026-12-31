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

  const $ = (selector) => document.querySelector(selector);
  const modeForm = $('#mode-form');
  const serverFields = $('#server-fields');
  const serverUrlInput = $('#server-url');
  const rememberInput = $('#remember-choice');
  const errorBox = $('#mode-error');
  const submitBtn = $('#mode-submit');
  const cancelBtn = $('#mode-cancel');
  const eyebrow = $('#mode-eyebrow');
  const versionLabel = $('#version-label');
  const submitLabel = submitBtn ? submitBtn.textContent : 'Продолжить';

  const hasPyWebView = () => Boolean(window.pywebview && window.pywebview.api);

  const client = {
    async getState() {
      if (hasPyWebView()) {
        return window.pywebview.api.get_state();
      }
      const response = await fetch('/api/state', { credentials: 'same-origin' });
      return response.json();
    },
    async submitChoice(payload) {
      if (hasPyWebView()) {
        return window.pywebview.api.submit_choice(payload);
      }
      const response = await fetch('/api/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify(payload),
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
  };

  function showError(message) {
    if (!errorBox) return;
    errorBox.textContent = message || '';
    errorBox.hidden = !message;
  }

  function setBusy(busy, label) {
    if (!submitBtn) return;
    submitBtn.disabled = busy;
    submitBtn.textContent = busy ? label : submitLabel;
  }

  function selectedMode() {
    const checked = document.querySelector('input[name="mode"]:checked');
    return checked ? checked.value : 'local';
  }

  function syncMode({ focusInput = false } = {}) {
    const isServer = selectedMode() === 'server';
    if (serverFields) serverFields.hidden = !isServer;
    if (serverUrlInput) serverUrlInput.required = isServer;
    if (focusInput && isServer && serverUrlInput) {
      serverUrlInput.focus();
    }
  }

  async function initialize() {
    try {
      const state = await client.getState();
      if (versionLabel && state.version) {
        versionLabel.textContent = `Версия ${state.version}`;
      }
      if (eyebrow) {
        eyebrow.textContent = state.reconfiguring ? 'Смена режима работы' : 'Первый запуск';
      }
      if (cancelBtn) {
        cancelBtn.hidden = !state.reconfiguring;
      }
      const modeValue = state.mode === 'server' ? 'server' : 'local';
      const radio = document.querySelector(`input[name="mode"][value="${modeValue}"]`);
      if (radio) radio.checked = true;
      if (serverUrlInput) serverUrlInput.value = state.server_url || '';
      if (rememberInput) rememberInput.checked = state.remember !== false;
      showError(state.error || '');
      syncMode({ focusInput: false });
    } catch {
      showError('Не удалось загрузить настройки запуска. Попробуйте перезапустить приложение.');
    }
  }

  document.querySelectorAll('input[name="mode"]').forEach((input) => {
    input.addEventListener('change', () => {
      showError('');
      syncMode({ focusInput: true });
    });
  });

  if (cancelBtn) {
    cancelBtn.addEventListener('click', async () => {
      const result = await client.cancel();
      if (!hasPyWebView() && result && result.target_url) {
        window.location.assign(result.target_url);
      }
    });
  }

  if (modeForm) {
    modeForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      showError('');
      const mode = selectedMode();
      setBusy(true, mode === 'server' ? 'Проверяем подключение…' : 'Запускаем…');
      try {
        const result = await client.submitChoice({
          mode,
          server_url: mode === 'server' && serverUrlInput ? serverUrlInput.value : '',
          remember: rememberInput ? rememberInput.checked : true,
        });
        if (!result || !result.ok) {
          showError((result && result.error) || 'Не удалось применить выбранный режим.');
          setBusy(false);
          return;
        }
        if (!hasPyWebView() && result.target_url) {
          window.location.assign(result.target_url);
        }
      } catch {
        showError('Не удалось применить выбранный режим. Попробуйте ещё раз.');
        setBusy(false);
      }
    });
  }

  const brandIcon = document.querySelector('[data-brand-icon]');
  if (brandIcon) {
    brandIcon.addEventListener('error', () => {
      brandIcon.hidden = true;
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
