/*
 * PassGuard shared UI utilities
 * -----------------------------
 * Hash router for the single-page views, navigation, toasts, clipboard
 * helpers, confirmation dialogs, number/time formatting, and small API
 * helpers. No password data is ever handled here.
 */
(function () {
  'use strict';

  const PG = (window.PassGuard = window.PassGuard || {});

  const $ = (selector, root) => (root || document).querySelector(selector);
  const $$ = (selector, root) => Array.from((root || document).querySelectorAll(selector));

  PG.$ = $;
  PG.$$ = $$;

  /* ------------------------------------------------------------------ *
   * DOM / icons
   * ------------------------------------------------------------------ */
  function createIcon(name, className) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', className || 'icon');
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
    use.setAttribute('href', '#i-' + name);
    svg.appendChild(use);
    return svg;
  }

  PG.createIcon = createIcon;

  function debounce(fn, wait) {
    let timer = null;
    return function debounced() {
      const args = arguments;
      const context = this;
      clearTimeout(timer);
      timer = setTimeout(() => fn.apply(context, args), wait);
    };
  }

  PG.debounce = debounce;

  /* ------------------------------------------------------------------ *
   * Formatting
   * ------------------------------------------------------------------ */
  function formatNumber(value, decimals) {
    const digits = typeof decimals === 'number' ? decimals : 0;
    return Number(value).toLocaleString('en-US', {
      minimumFractionDigits: digits,
      maximumFractionDigits: digits
    });
  }

  PG.formatNumber = formatNumber;

  function parseUtc(value) {
    if (!value) return null;
    let normalized = value;
    if (!/[zZ]|[+-]\d{2}:?\d{2}$/.test(normalized)) normalized += 'Z';
    const date = new Date(normalized);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  PG.parseUtc = parseUtc;

  function formatRelativeTime(value) {
    const date = value instanceof Date ? value : parseUtc(value);
    if (!date) return String(value || '');
    const seconds = Math.round((date.getTime() - Date.now()) / 1000);
    const abs = Math.abs(seconds);
    if (abs < 45) return 'just now';
    if (abs < 90) return seconds < 0 ? 'a minute ago' : 'in a minute';
    const minutes = Math.round(seconds / 60);
    if (Math.abs(minutes) < 60) return seconds < 0 ? Math.abs(minutes) + ' min ago' : 'in ' + minutes + ' min';
    const hours = Math.round(minutes / 60);
    if (Math.abs(hours) < 24) return seconds < 0 ? Math.abs(hours) + ' hr ago' : 'in ' + hours + ' hr';
    const days = Math.round(hours / 24);
    if (Math.abs(days) < 30) return seconds < 0 ? Math.abs(days) + ' day' + (Math.abs(days) === 1 ? '' : 's') + ' ago' : 'in ' + days + ' days';
    const months = Math.round(days / 30);
    if (Math.abs(months) < 12) return seconds < 0 ? Math.abs(months) + ' mo ago' : 'in ' + months + ' mo';
    const years = Math.round(months / 12);
    return seconds < 0 ? Math.abs(years) + ' yr ago' : 'in ' + years + ' yr';
  }

  function formatDateTime(value) {
    const date = value instanceof Date ? value : parseUtc(value);
    if (!date) return String(value || '');
    return date.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      timeZoneName: 'short'
    });
  }

  PG.formatRelativeTime = formatRelativeTime;
  PG.formatDateTime = formatDateTime;

  function refreshTimes(root) {
    $$('time[data-utc]', root || document).forEach((node) => {
      const raw = node.getAttribute('data-utc');
      const date = parseUtc(raw);
      if (!date) return;
      node.textContent = formatRelativeTime(date);
      node.setAttribute('title', formatDateTime(date));
      node.setAttribute('datetime', raw);
    });
  }

  PG.refreshTimes = refreshTimes;

  /* ------------------------------------------------------------------ *
   * API helper
   * ------------------------------------------------------------------ */
  async function fetchJSON(url, options) {
    const config = Object.assign(
      {
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
        cache: 'no-store'
      },
      options || {}
    );
    if (config.body && !config.headers['Content-Type']) {
      config.headers = Object.assign({}, config.headers, {
        'Content-Type': 'application/json'
      });
    }
    const response = await fetch(url, config);
    let payload = null;
    try {
      payload = await response.json();
    } catch (error) {
      payload = null;
    }
    if (!response.ok) {
      const message =
        (payload && (payload.error || payload.message)) ||
        'Request failed with HTTP ' + response.status + '.';
      const error = new Error(message);
      error.status = response.status;
      error.payload = payload;
      throw error;
    }
    return payload;
  }

  PG.fetchJSON = fetchJSON;

  /* ------------------------------------------------------------------ *
   * Clipboard
   * ------------------------------------------------------------------ */
  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (error) {
      // Fall through to the legacy path.
    }

    try {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.top = '-1000px';
      textarea.style.left = '-1000px';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.focus();
      textarea.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(textarea);
      return ok;
    } catch (error) {
      return false;
    }
  }

  PG.copyText = copyText;

  /* ------------------------------------------------------------------ *
   * Toasts
   * ------------------------------------------------------------------ */
  const TOAST_ICONS = {
    success: 'check',
    error: 'alert',
    warning: 'alert',
    info: 'info'
  };

  function toast(message, type, title) {
    const stack = $('#toast-stack');
    if (!stack) return;
    const kind = TOAST_ICONS[type] ? type : 'info';
    const node = document.createElement('div');
    node.className = 'toast toast-' + kind;

    const iconWrap = document.createElement('span');
    iconWrap.className = 'toast-icon';
    iconWrap.appendChild(createIcon(TOAST_ICONS[kind], 'icon'));
    node.appendChild(iconWrap);

    const content = document.createElement('div');
    content.className = 'toast-content';
    if (title) {
      const heading = document.createElement('strong');
      heading.textContent = title;
      content.appendChild(heading);
    }
    const text = document.createElement('span');
    text.textContent = String(message || '');
    content.appendChild(text);
    node.appendChild(content);

    stack.appendChild(node);
    while (stack.children.length > 3) {
      stack.removeChild(stack.firstElementChild);
    }
    const remove = () => {
      node.classList.add('is-leaving');
      window.setTimeout(() => node.remove(), 240);
    };
    window.setTimeout(remove, 4800);
    node.addEventListener('click', remove);
  }

  PG.toast = toast;

  /* ------------------------------------------------------------------ *
   * Confirmation dialog
   * ------------------------------------------------------------------ */
  function confirmDialog(options) {
    const config = Object.assign(
      {
        title: 'Are you sure?',
        message: '',
        confirmLabel: 'Confirm',
        cancelLabel: 'Cancel',
        danger: true
      },
      options || {}
    );

    return new Promise((resolve) => {
      const root = $('#modal-root');
      if (!root) {
        resolve(window.confirm(config.message || config.title));
        return;
      }

      const previouslyFocused = document.activeElement;
      const overlay = document.createElement('div');
      overlay.className = 'modal-overlay';
      overlay.setAttribute('role', 'presentation');

      const dialog = document.createElement('div');
      dialog.className = 'modal';
      dialog.setAttribute('role', 'dialog');
      dialog.setAttribute('aria-modal', 'true');
      dialog.setAttribute('aria-labelledby', 'modal-title');

      const icon = document.createElement('div');
      icon.className = 'modal-icon';
      icon.appendChild(createIcon('alert', 'icon'));
      dialog.appendChild(icon);

      const heading = document.createElement('h3');
      heading.id = 'modal-title';
      heading.textContent = config.title;
      dialog.appendChild(heading);

      const body = document.createElement('p');
      body.textContent = config.message;
      dialog.appendChild(body);

      const actions = document.createElement('div');
      actions.className = 'modal-actions';

      const cancel = document.createElement('button');
      cancel.type = 'button';
      cancel.className = 'btn btn-ghost';
      cancel.textContent = config.cancelLabel;

      const confirm = document.createElement('button');
      confirm.type = 'button';
      confirm.className = 'btn ' + (config.danger ? 'btn-primary' : 'btn-primary');
      confirm.textContent = config.confirmLabel;
      if (config.danger) {
        confirm.style.background = 'linear-gradient(120deg, #fb7185, #f43f5e)';
        confirm.style.borderColor = 'rgba(251, 113, 133, 0.5)';
        confirm.style.color = '#19060a';
        confirm.style.boxShadow = '0 10px 30px rgba(251, 113, 133, 0.18)';
      }

      actions.appendChild(cancel);
      actions.appendChild(confirm);
      dialog.appendChild(actions);
      overlay.appendChild(dialog);
      root.appendChild(overlay);

      const previousOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';

      const close = (result) => {
        document.removeEventListener('keydown', onKeyDown);
        document.body.style.overflow = previousOverflow;
        overlay.remove();
        if (previouslyFocused && typeof previouslyFocused.focus === 'function') {
          previouslyFocused.focus();
        }
        resolve(result);
      };

      const onKeyDown = (event) => {
        if (event.key === 'Escape') {
          event.preventDefault();
          close(false);
        }
        if (event.key === 'Tab') {
          const focusable = [cancel, confirm];
          const index = focusable.indexOf(document.activeElement);
          if (event.shiftKey && index <= 0) {
            event.preventDefault();
            confirm.focus();
          } else if (!event.shiftKey && index === focusable.length - 1) {
            event.preventDefault();
            cancel.focus();
          }
        }
      };

      cancel.addEventListener('click', () => close(false));
      confirm.addEventListener('click', () => close(true));
      overlay.addEventListener('click', (event) => {
        if (event.target === overlay) close(false);
      });
      document.addEventListener('keydown', onKeyDown);
      window.setTimeout(() => cancel.focus(), 30);
    });
  }

  PG.confirmDialog = confirmDialog;

  /* ------------------------------------------------------------------ *
   * Header, mobile navigation, hero stats
   * ------------------------------------------------------------------ */
  function initNavigation() {
    const toggle = $('#nav-toggle');
    const nav = $('#primary-nav');
    if (!toggle || !nav) return;

    const iconUse = toggle.querySelector('use');
    const setOpen = (open) => {
      nav.classList.toggle('is-open', open);
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (iconUse) iconUse.setAttribute('href', open ? '#i-x' : '#i-menu');
    };

    toggle.addEventListener('click', () => {
      setOpen(!nav.classList.contains('is-open'));
    });

    nav.addEventListener('click', (event) => {
      if (event.target.closest('a')) setOpen(false);
    });

    document.addEventListener('click', (event) => {
      if (!nav.classList.contains('is-open')) return;
      if (!nav.contains(event.target) && !toggle.contains(event.target)) setOpen(false);
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && nav.classList.contains('is-open')) {
        setOpen(false);
        toggle.focus();
      }
    });

    window.addEventListener('resize', () => {
      if (window.innerWidth > 980) setOpen(false);
    });
  }

  function initHeaderState() {
    const header = $('#site-header');
    if (!header) return;
    const update = () => header.classList.toggle('is-scrolled', window.scrollY > 8);
    update();
    window.addEventListener('scroll', update, { passive: true });
  }

  /* ------------------------------------------------------------------ *
   * Hash router: #/analyzer, #/generator, #/vault, #/awareness, #/dashboard
   * ------------------------------------------------------------------ */
  const ROUTES = {
    analyzer: 'PassGuard · Test, fix, and understand your passwords',
    generator: 'PassGuard · Password & passphrase generator',
    vault: 'PassGuard · Encrypted browser vault',
    awareness: 'PassGuard · Cyber Security Awareness Hub',
    dashboard: 'PassGuard · Local activity dashboard'
  };
  const DEFAULT_ROUTE = 'analyzer';
  const AWARENESS_ANCHORS = ['attacks', 'myths', 'defenses', 'phishing', 'privacy'];
  const ANCHOR_PATTERN = /^[A-Za-z][A-Za-z0-9_-]*$/;

  let currentRoute = null;
  let routerReady = false;

  function hasRoute(name) {
    return Object.prototype.hasOwnProperty.call(ROUTES, name);
  }

  function prefersReducedMotion() {
    return Boolean(
      window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  }

  function canonicalHash(route, anchor) {
    return '#/' + route + (anchor ? '#' + anchor : '');
  }

  /**
   * Accept modern route hashes (#/awareness#privacy) plus legacy bare
   * hashes (#generator, #attacks, #privacy) and return the route + anchor.
   */
  function resolveHash() {
    const original = String(window.location.hash || '');
    const raw = original.replace(/^#/, '');
    if (!raw) return { route: DEFAULT_ROUTE, anchor: '', canonical: true };

    if (raw.charAt(0) === '/') {
      const body = raw.slice(1);
      const split = body.indexOf('#');
      const route = (split === -1 ? body : body.slice(0, split)).replace(/\/+$/, '').toLowerCase();
      const candidate = split === -1 ? '' : body.slice(split + 1);
      const anchor = ANCHOR_PATTERN.test(candidate) ? candidate : '';
      if (hasRoute(route)) {
        return {
          route: route,
          anchor: anchor,
          canonical: original === canonicalHash(route, anchor)
        };
      }
      return { route: DEFAULT_ROUTE, anchor: '', canonical: true };
    }

    const bare = raw.toLowerCase();
    if (hasRoute(bare)) {
      return { route: bare, anchor: bare === 'analyzer' ? 'analyzer' : '', canonical: true };
    }
    if (AWARENESS_ANCHORS.indexOf(bare) !== -1) {
      return { route: 'awareness', anchor: bare, canonical: true };
    }
    if (bare === 'privacy-model') {
      return { route: 'analyzer', anchor: 'privacy-model', canonical: true };
    }
    return { route: DEFAULT_ROUTE, anchor: '', canonical: true };
  }

  function applyRoute(route, anchor, options) {
    const config = options || {};
    const target = hasRoute(route) ? route : DEFAULT_ROUTE;
    const views = $$('[data-view]');
    if (!views.length) return;

    const previous = currentRoute;
    const changed = previous !== target;
    const targetView =
      views.find((view) => view.getAttribute('data-view') === target) || null;

    for (const view of views) {
      const active = view === targetView;
      view.hidden = !active;
      view.classList.toggle('is-active', active);
    }

    for (const link of $$('[data-route-link]')) {
      const active = link.getAttribute('data-route-link') === target;
      link.classList.toggle('is-active', active);
      if (active) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }

    if (
      previous === 'vault' &&
      target !== 'vault' &&
      PG.vault &&
      typeof PG.vault.onHide === 'function'
    ) {
      PG.vault.onHide();
    }

    currentRoute = target;
    document.title = ROUTES[target];

    // Position the view before show hooks run (vault may open the entry form).
    const anchorNode = anchor ? document.getElementById(anchor) : null;
    const anchorView = anchorNode ? anchorNode.closest('[data-view]') : null;
    const anchorInView = Boolean(
      anchorNode && (!anchorView || anchorView.getAttribute('data-view') === target)
    );

    if (anchorInView) {
      window.requestAnimationFrame(() => {
        anchorNode.scrollIntoView({
          behavior: prefersReducedMotion() ? 'auto' : 'smooth',
          block: 'start'
        });
      });
    } else if (changed || config.initial) {
      window.scrollTo(0, 0);
    }

    document.dispatchEvent(
      new CustomEvent('pg:view-changed', {
        detail: {
          route: target,
          previous: previous,
          anchor: anchorInView ? anchor : ''
        }
      })
    );

    if (
      target === 'vault' &&
      changed &&
      PG.vault &&
      typeof PG.vault.onShow === 'function'
    ) {
      PG.vault.onShow();
    }
  }

  function handleHashChange() {
    const resolved = resolveHash();
    const normalized = canonicalHash(resolved.route, resolved.anchor);

    // Error pages use the same template without app views. Route their hash
    // links through the server so the SPA document loads normally.
    if (!$$('[data-view]').length) {
      if (window.location.hash && window.location.pathname !== '/') {
        window.location.replace('/' + normalized);
      }
      return;
    }

    if (
      resolved.canonical &&
      window.location.hash !== normalized &&
      window.history &&
      typeof window.history.replaceState === 'function'
    ) {
      window.history.replaceState(null, '', normalized);
    }
    applyRoute(resolved.route, resolved.anchor, { initial: false });
  }

  function navigate(route, options) {
    const config = options || {};
    const target = hasRoute(route) ? route : DEFAULT_ROUTE;
    const rawAnchor = String(config.anchor || '').replace(/^#/, '');
    const anchor = ANCHOR_PATTERN.test(rawAnchor) ? rawAnchor : '';
    const hash = canonicalHash(target, anchor);
    if (window.location.hash === hash) {
      applyRoute(target, anchor, { initial: false });
      return true;
    }
    window.location.hash = hash;
    return true;
  }

  function initRouter() {
    if (routerReady) return;
    routerReady = true;
    window.addEventListener('hashchange', handleHashChange);
    handleHashChange();
  }

  PG.router = {
    routes: Object.keys(ROUTES),
    navigate: navigate,
    current: function current() {
      return currentRoute || resolveHash().route;
    },
    refresh: function refresh() {
      if (routerReady) handleHashChange();
    }
  };

  function initSkipLink() {
    const link = $('.skip-link');
    const main = $('#main-content');
    if (!link || !main) return;
    link.addEventListener('click', (event) => {
      event.preventDefault();
      if (typeof main.focus === 'function') main.focus({ preventScroll: true });
      main.scrollIntoView({ block: 'start' });
    });
  }

  function renderHeroStats(stats) {
    const data = stats || (PG.activity ? PG.activity.getStats(14) : null);
    if (!data) return;
    const total = $('#hero-total');
    const weak = $('#hero-weak-pct');
    const breached = $('#hero-breached');
    const live = $('#hero-live-count');
    if (total) total.textContent = formatNumber(data.total || 0);
    if (weak) weak.textContent = Number(data.weak_pct || 0).toFixed(1) + '%';
    if (breached) breached.textContent = formatNumber(data.breached || 0);
    if (live) live.textContent = formatNumber(data.total || 0);
  }

  function initHeroStats() {
    if (!$('#hero-total')) return;
    renderHeroStats();
    document.addEventListener('pg:activity-changed', (event) => {
      renderHeroStats(event.detail && event.detail.stats ? event.detail.stats : null);
    });
    document.addEventListener('pg:view-changed', (event) => {
      if (event.detail && event.detail.route === 'analyzer') renderHeroStats();
    });
  }

  function init() {
    initNavigation();
    initHeaderState();
    initSkipLink();
    initRouter();
    initHeroStats();
    refreshTimes();
  }

  // Wait for DOMContentLoaded so every deferred module (vault, activity,
  // analyzer, dashboard) registers itself before the first route is applied.
  if (document.readyState === 'complete') {
    init();
  } else {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  }
})();
