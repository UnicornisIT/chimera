(function () {
  'use strict';

  if (window.__chimeraNavGuardInstalled) {
    return;
  }
  window.__chimeraNavGuardInstalled = true;

  function openExternal(url) {
    const api = window.pywebview && window.pywebview.api;
    if (!api || typeof api.open_external_url !== 'function') {
      return;
    }
    try {
      const result = api.open_external_url(url);
      if (result && typeof result.catch === 'function') {
        result.catch(() => {});
      }
    } catch {
      // Blocked or unavailable external links are ignored in the renderer.
    }
  }

  function handleLinkClick(event) {
    if (!event.target || typeof event.target.closest !== 'function') {
      return;
    }
    const anchor = event.target.closest('a[href]');
    if (!anchor) {
      return;
    }
    const rawHref = (anchor.getAttribute('href') || '').trim();
    if (!rawHref || rawHref.startsWith('#')) {
      return;
    }

    let resolved;
    try {
      resolved = new URL(rawHref, window.location.href);
    } catch {
      event.preventDefault();
      return;
    }

    const scheme = resolved.protocol.toLowerCase();
    if (scheme === 'blob:') {
      if (!anchor.hasAttribute('download')) {
        event.preventDefault();
      }
      return;
    }

    if (scheme !== 'http:' && scheme !== 'https:') {
      event.preventDefault();
      if (scheme === 'mailto:') {
        openExternal(rawHref);
      }
      return;
    }

    if (resolved.origin === window.location.origin) {
      if (anchor.getAttribute('target') === '_blank' && !anchor.hasAttribute('download')) {
        event.preventDefault();
        window.location.assign(resolved.href);
      }
      return;
    }

    event.preventDefault();
    openExternal(resolved.href);
  }

  document.addEventListener('click', handleLinkClick, true);

  window.open = function (rawUrl) {
    if (!rawUrl) {
      return null;
    }
    try {
      const resolved = new URL(String(rawUrl), window.location.href);
      const scheme = resolved.protocol.toLowerCase();
      if (scheme === 'http:' || scheme === 'https:') {
        if (resolved.origin === window.location.origin) {
          window.location.assign(resolved.href);
        } else {
          openExternal(resolved.href);
        }
      } else if (scheme === 'mailto:') {
        openExternal(String(rawUrl));
      }
    } catch {
      // Invalid URLs are blocked.
    }
    return null;
  };
})();
