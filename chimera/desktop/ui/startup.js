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

  const statusEl = document.getElementById('startup-status');
  const versionEl = document.getElementById('startup-version');
  const brandIcon = document.querySelector('[data-brand-icon]');
  if (brandIcon) {
    brandIcon.addEventListener('error', () => {
      brandIcon.hidden = true;
    });
  }

  const hasPyWebView = () => Boolean(window.pywebview && window.pywebview.api);

  async function loadStartupState() {
    try {
      let state;
      if (hasPyWebView() && typeof window.pywebview.api.get_startup_state === 'function') {
        state = await window.pywebview.api.get_startup_state();
      } else {
        const response = await fetch('/api/startup-state', { credentials: 'same-origin' });
        if (!response.ok) return;
        state = await response.json();
      }
      if (statusEl && state && state.status) {
        statusEl.textContent = state.status;
      }
      if (versionEl && state && state.version) {
        versionEl.textContent = `Версия ${state.version}`;
        versionEl.hidden = false;
      }
    } catch {
      // Startup splash remains visible while the host finishes initialization.
    }
  }

  if (hasPyWebView()) {
    loadStartupState();
  } else {
    window.addEventListener('pywebviewready', loadStartupState, { once: true });
    window.addEventListener('DOMContentLoaded', () => {
      if (!hasPyWebView()) loadStartupState();
    }, { once: true });
  }
})();
