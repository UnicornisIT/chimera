(function () {
  'use strict';

  if (window.chimeraUpdaterInitialized) return;
  window.chimeraUpdaterInitialized = true;

  const STATE_LABELS = {
    idle: 'Не проверено',
    disabled: 'Только в приложении',
    checking: 'Проверяем…',
    current: 'Актуальная версия',
    offline: 'Нет сети',
    available: 'Доступно обновление',
    downloading: 'Скачивание…',
    downloaded: 'Проверено',
    installing: 'Установка…',
    error: 'Ошибка',
  };

  const ACTIVE_STATES = new Set(['checking', 'downloading', 'installing']);
  const POLL_DELAY_MS = 750;
  const MAX_IDLE_POLLS = 24;

  let api = null;
  let started = false;
  let pollTimer = null;
  let idlePolls = 0;
  let noticeActiveChannel = null;
  let closedNoticeKey = '';

  function noticeKey(value) {
    return `${value.channel || ''}:${value.state || ''}:${value.version || ''}:${value.error || ''}`;
  }

  function formatTimestamp(isoString) {
    if (!isoString) return '';
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return '';
    try {
      return ` · Проверено: ${date.toLocaleString('ru-RU', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })}`;
    } catch {
      return '';
    }
  }

  function formatBytesMb(bytes) {
    const num = Number(bytes) || 0;
    return (num / 1048576).toFixed(1).replace('.', ',');
  }

  function badgeClass(state) {
    if (state === 'error') return 'badge badge-danger';
    if (state === 'current' || state === 'downloaded') return 'badge badge-success';
    if (state === 'offline') return 'badge badge-warning';
    return 'badge badge-info';
  }

  function stateMessage(value) {
    const current = value.current_version || '—';
    const next = value.version || '';
    switch (value.state) {
      case 'idle':
        return `Текущая версия: ${current}. Проверка ещё не выполнялась.`;
      case 'disabled':
        return 'Проверка обновлений доступна только в установленном приложении Chimera.';
      case 'checking':
        return `Проверяем наличие новых версий…`;
      case 'current':
        return `Установлена актуальная версия (${current}). Новых обновлений нет.`;
      case 'offline':
        return value.error || 'Нет подключения к сети. Приложение продолжает работать в обычном режиме.';
      case 'available':
        return `Доступна новая версия ${next} (текущая: ${current}).`;
      case 'downloading': {
        const percent = Number(value.percent) || 0;
        const done = formatBytesMb(value.downloaded);
        const total = formatBytesMb(value.total);
        return `Скачивание версии ${next}: ${percent}% (${done} из ${total} МБ).`;
      }
      case 'downloaded':
        if (value.error) return value.error;
        return value.install_supported
          ? `Версия ${next} загружена и проверена. Нажмите «Перезапустить и установить», чтобы применить обновление.`
          : `Версия ${next} загружена и прошла проверку подлинности. Установка доступна в установленной Windows-версии приложения.`;
      case 'installing':
        return 'Подтвердите установку обновления. После подтверждения приложение закроется и перезапустится.';
      case 'error':
        return value.error || 'Не удалось проверить или загрузить обновление. Повторите попытку позже.';
      default:
        return '';
    }
  }

  function appendInlineNodes(target, text) {
    const pattern = /`([^`\n]+)`|\[([^\]\n]+)\]\((https:\/\/[^\s)]+)\)|\*\*([^\n]+?)\*\*/g;
    let offset = 0;
    for (const match of text.matchAll(pattern)) {
      if (match.index > offset) {
        target.appendChild(document.createTextNode(text.slice(offset, match.index)));
      }
      if (match[1] !== undefined) {
        const code = document.createElement('code');
        code.textContent = match[1];
        target.appendChild(code);
      } else if (match[2] !== undefined && match[3] !== undefined) {
        const link = document.createElement('a');
        link.href = match[3];
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = match[2];
        target.appendChild(link);
      } else if (match[4] !== undefined) {
        const strong = document.createElement('strong');
        strong.textContent = match[4];
        target.appendChild(strong);
      }
      offset = match.index + match[0].length;
    }
    if (offset < text.length) {
      target.appendChild(document.createTextNode(text.slice(offset)));
    }
  }

  function renderReleaseNotes(container, markdownText) {
    if (!container) return;
    const text = String(markdownText || '').trim();
    if (!text) {
      container.hidden = true;
      container.textContent = '';
      container.dataset.rendered = '';
      return;
    }
    container.hidden = false;
    if (container.dataset.rendered === text) return;
    container.dataset.rendered = text;
    container.textContent = '';

    const lines = text.slice(0, 4000).replace(/\r\n?/g, '\n').split('\n');
    let listEl = null;
    let listTag = '';

    function closeList() {
      listEl = null;
      listTag = '';
    }

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) {
        closeList();
        continue;
      }
      const heading = /^(#{1,4})\s+(.+)$/.exec(trimmed);
      if (heading) {
        closeList();
        const level = Math.min(heading[1].length + 2, 6);
        const el = document.createElement(`h${level}`);
        appendInlineNodes(el, heading[2]);
        container.appendChild(el);
        continue;
      }
      const quote = /^>\s*(.+)$/.exec(trimmed);
      if (quote) {
        closeList();
        const bq = document.createElement('blockquote');
        appendInlineNodes(bq, quote[1]);
        container.appendChild(bq);
        continue;
      }
      const bullet = /^[-*+]\s+(.+)$/.exec(trimmed);
      const ordered = /^\d+[.)]\s+(.+)$/.exec(trimmed);
      if (bullet || ordered) {
        const nextTag = ordered ? 'ol' : 'ul';
        if (!listEl || listTag !== nextTag) {
          listEl = document.createElement(nextTag);
          listTag = nextTag;
          container.appendChild(listEl);
        }
        const li = document.createElement('li');
        appendInlineNodes(li, (ordered || bullet)[1]);
        listEl.appendChild(li);
        continue;
      }
      closeList();
      const p = document.createElement('p');
      appendInlineNodes(p, trimmed);
      container.appendChild(p);
    }
  }

  function renderAboutPage(root, channels) {
    const desktopPanel = root.querySelector('[data-desktop-only]');
    const browserPanel = root.querySelector('[data-browser-only]');
    if (desktopPanel) desktopPanel.hidden = false;
    if (browserPanel) browserPanel.hidden = true;

    let anyBusy = false;
    const anyInstalling = ['stable', 'preview'].some(
      (key) => channels[key] && channels[key].state === 'installing'
    );
    for (const name of ['stable', 'preview']) {
      const value = channels[name];
      const card = root.querySelector(`[data-update-card="${name}"]`);
      if (!value || !card) continue;

      const busy = ACTIVE_STATES.has(value.state);
      anyBusy = anyBusy || busy;

      const badge = card.querySelector('[data-update-badge]');
      if (badge) {
        badge.textContent = STATE_LABELS[value.state] || value.state;
        badge.className = badgeClass(value.state);
      }

      const currentEl = card.querySelector('[data-update-current]');
      if (currentEl && value.current_version) {
        currentEl.textContent = value.current_version;
      }

      const checkedEl = card.querySelector('[data-update-last-checked]');
      if (checkedEl) {
        checkedEl.textContent = formatTimestamp(value.last_checked_at);
      }

      const statusEl = card.querySelector('[data-update-status]');
      if (statusEl) {
        statusEl.textContent = stateMessage(value);
      }

      const notesEl = card.querySelector('[data-update-notes]');
      renderReleaseNotes(notesEl, value.version ? value.notes : '');

      const progressEl = card.querySelector('[data-update-progress]');
      if (progressEl) {
        const showProgress = value.state === 'downloading';
        progressEl.hidden = !showProgress;
        progressEl.value = showProgress ? Number(value.percent) || 0 : 0;
      }

      const checkBtn = card.querySelector('[data-check-update]');
      if (checkBtn) {
        checkBtn.disabled = busy || anyInstalling || value.state === 'disabled';
      }

      const downloadBtn = card.querySelector('[data-download-update]');
      if (downloadBtn) {
        const canDownload = value.state === 'available' && !anyInstalling;
        downloadBtn.hidden = value.state !== 'available' && value.state !== 'downloading';
        downloadBtn.disabled = !canDownload;
        downloadBtn.textContent =
          value.state === 'downloading' ? 'Скачивание…' : 'Скачать обновление';
      }

      const installBtn = card.querySelector('[data-install-update]');
      if (installBtn) {
        const showInstall =
          (value.state === 'downloaded' && Boolean(value.install_supported)) ||
          value.state === 'installing';
        installBtn.hidden = !showInstall;
        installBtn.disabled = anyInstalling || value.state !== 'downloaded';
        installBtn.textContent =
          value.state === 'installing' ? 'Установка…' : 'Перезапустить и установить';
      }

      const dismissBtn = card.querySelector('[data-dismiss-update]');
      if (dismissBtn) {
        const showDismiss = value.state === 'available' && !value.dismissed;
        dismissBtn.hidden = !showDismiss;
        dismissBtn.disabled = busy || anyInstalling;
      }
    }
    return anyBusy;
  }

  function pickNoticeChannel(channels) {
    const entries = [channels.stable, channels.preview].filter(Boolean);
    for (const st of ['installing', 'downloading', 'downloaded']) {
      const found = entries.find((item) => item.state === st && noticeKey(item) !== closedNoticeKey);
      if (found) return found;
    }
    if (noticeActiveChannel) {
      const activeEntry = channels[noticeActiveChannel];
      if (
        activeEntry &&
        activeEntry.state === 'error' &&
        noticeKey(activeEntry) !== closedNoticeKey
      ) {
        return activeEntry;
      }
    }
    return entries.find((item) => item.state === 'available' && !item.dismissed) || null;
  }

  function ensureNoticeElement() {
    let notice = document.querySelector('.desktop-update-notice');
    if (notice) return notice;
    notice = document.createElement('aside');
    notice.className = 'desktop-update-notice';
    notice.setAttribute('role', 'status');
    notice.setAttribute('aria-live', 'polite');

    const title = document.createElement('p');
    title.className = 'desktop-update-notice-title';
    title.dataset.noticeTitle = '';

    const body = document.createElement('p');
    body.className = 'desktop-update-notice-body';
    body.dataset.noticeBody = '';

    const progress = document.createElement('progress');
    progress.className = 'update-progress';
    progress.max = 100;
    progress.value = 0;
    progress.hidden = true;
    progress.dataset.noticeProgress = '';

    const actions = document.createElement('div');
    actions.className = 'desktop-update-notice-actions';

    const downloadBtn = document.createElement('button');
    downloadBtn.type = 'button';
    downloadBtn.className = 'btn btn-primary';
    downloadBtn.dataset.noticeDownload = '';

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.className = 'btn btn-secondary';
    dismissBtn.textContent = 'Напомнить позже';
    dismissBtn.dataset.noticeDismiss = '';

    actions.append(downloadBtn, dismissBtn);
    notice.append(title, body, progress, actions);
    document.body.appendChild(notice);
    return notice;
  }

  function renderNotice(channels) {
    const selected = pickNoticeChannel(channels);
    const existing = document.querySelector('.desktop-update-notice');
    if (!selected) {
      if (existing) existing.remove();
      return false;
    }
    const notice = ensureNoticeElement();
    const channel = selected.channel;
    const title = notice.querySelector('[data-notice-title]');
    const body = notice.querySelector('[data-notice-body]');
    const progress = notice.querySelector('[data-notice-progress]');
    const downloadBtn = notice.querySelector('[data-notice-download]');
    const dismissBtn = notice.querySelector('[data-notice-dismiss]');

    if (title) {
      if (selected.state === 'downloaded') {
        title.textContent = `Обновление ${selected.version} проверено`;
      } else if (selected.state === 'installing') {
        title.textContent = `Установка обновления ${selected.version}`;
      } else if (selected.state === 'error') {
        title.textContent = 'Ошибка обновления';
      } else {
        title.textContent = `Доступно обновление ${selected.version}`;
      }
    }
    if (body) {
      if (selected.state === 'available') {
        const extra = selected.summary ? ` ${selected.summary}` : '';
        body.textContent = `Текущая версия: ${selected.current_version}.${extra}`;
      } else {
        body.textContent = stateMessage(selected);
      }
    }
    if (progress) {
      const showProgress = selected.state === 'downloading';
      progress.hidden = !showProgress;
      progress.value = showProgress ? Number(selected.percent) || 0 : 0;
    }
    if (downloadBtn) {
      if (selected.state === 'downloaded') {
        if (selected.install_supported) {
          downloadBtn.hidden = false;
          downloadBtn.disabled = false;
          downloadBtn.textContent = 'Перезапустить и установить';
          downloadBtn.onclick = () => {
            closedNoticeKey = '';
            noticeActiveChannel = channel;
            invoke(channel, 'install_update');
          };
        } else {
          downloadBtn.hidden = true;
          downloadBtn.onclick = null;
        }
      } else if (selected.state === 'installing') {
        downloadBtn.hidden = false;
        downloadBtn.disabled = true;
        downloadBtn.textContent = 'Установка…';
        downloadBtn.onclick = null;
      } else if (selected.state === 'error') {
        downloadBtn.hidden = false;
        downloadBtn.disabled = false;
        downloadBtn.textContent = 'Повторить проверку';
        downloadBtn.onclick = () => {
          closedNoticeKey = '';
          noticeActiveChannel = null;
          invoke(channel, 'check_for_update');
        };
      } else {
        downloadBtn.hidden = false;
        downloadBtn.disabled = selected.state !== 'available';
        downloadBtn.textContent =
          selected.state === 'downloading' ? 'Скачивание…' : 'Скачать обновление';
        downloadBtn.onclick = () => {
          closedNoticeKey = '';
          noticeActiveChannel = channel;
          invoke(channel, 'download_update');
        };
      }
    }
    if (dismissBtn) {
      const isClosable = selected.state === 'downloaded' || selected.state === 'error';
      dismissBtn.hidden = selected.state === 'downloading' || selected.state === 'installing';
      dismissBtn.textContent = isClosable ? 'Закрыть' : 'Напомнить позже';
      dismissBtn.onclick = () => {
        if (isClosable) {
          closedNoticeKey = noticeKey(selected);
          if (selected.state === 'error' && noticeActiveChannel === channel) {
            noticeActiveChannel = null;
          }
          notice.remove();
          return;
        }
        invoke(channel, 'dismiss_update_notice');
      };
    }
    return ACTIVE_STATES.has(selected.state);
  }

  function schedulePoll() {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(poll, POLL_DELAY_MS);
  }

  async function poll() {
    if (!api) return;
    try {
      const channels = await api.get_update_channels();
      const root = document.querySelector('[data-desktop-updates]');
      const busy = root ? renderAboutPage(root, channels) : renderNotice(channels);
      idlePolls += 1;
      if (busy || idlePolls < MAX_IDLE_POLLS) {
        schedulePoll();
      }
    } catch {
      const root = document.querySelector('[data-desktop-updates]');
      if (root) {
        root.querySelectorAll('[data-update-status]').forEach((el) => {
          el.textContent = 'Не удалось связаться с клиентом обновлений. Повторите попытку позже.';
        });
      }
    }
  }

  async function invoke(channel, method) {
    if (!api || typeof api[method] !== 'function') return;
    try {
      await api[method](channel);
      idlePolls = 0;
      await poll();
    } catch {
      const root = document.querySelector('[data-desktop-updates]');
      const card = root && root.querySelector(`[data-update-card="${channel}"]`);
      const statusEl = card && card.querySelector('[data-update-status]');
      if (statusEl) {
        statusEl.textContent = 'Не удалось выполнить действие. Повторите попытку позже.';
      }
    }
  }

  function bindAboutCards() {
    const root = document.querySelector('[data-desktop-updates]');
    if (!root) return;
    for (const name of ['stable', 'preview']) {
      const card = root.querySelector(`[data-update-card="${name}"]`);
      if (!card) continue;
      const checkBtn = card.querySelector('[data-check-update]');
      const downloadBtn = card.querySelector('[data-download-update]');
      const installBtn = card.querySelector('[data-install-update]');
      const dismissBtn = card.querySelector('[data-dismiss-update]');
      if (checkBtn) {
        checkBtn.addEventListener('click', () => invoke(name, 'check_for_update'));
      }
      if (downloadBtn) {
        downloadBtn.addEventListener('click', () => invoke(name, 'download_update'));
      }
      if (installBtn) {
        installBtn.addEventListener('click', () => invoke(name, 'install_update'));
      }
      if (dismissBtn) {
        dismissBtn.addEventListener('click', () => invoke(name, 'dismiss_update_notice'));
      }
    }
  }

  function start() {
    if (started) return;
    const bridge = window.pywebview && window.pywebview.api;
    if (!bridge || typeof bridge.get_update_channels !== 'function') return;
    started = true;
    api = bridge;
    bindAboutCards();
    poll();
  }

  window.addEventListener('pywebviewready', start, { once: true });
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, { once: true });
  } else {
    start();
  }
})();
