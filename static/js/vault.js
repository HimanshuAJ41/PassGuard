/*
 * PassGuard encrypted browser vault
 * ---------------------------------
 * A small, Google Password Manager-style vault that never leaves this browser.
 *
 * Storage format (localStorage key "passguard.vault.v1"):
 *   {
 *     version: 1,
 *     kdf: "PBKDF2-SHA256",
 *     cipher: "AES-256-GCM",
 *     iterations: 310000,
 *     salt: base64(16 random bytes),
 *     iv: base64(12 random bytes),
 *     ciphertext: base64(AES-GCM(JSON.stringify({ entries, updatedAt }))),
 *     updatedAt: ISO timestamp
 *   }
 *
 * The master password is never stored. The derived CryptoKey and the
 * decrypted entries exist only in this closure's memory while the vault is
 * unlocked. Navigating away or pressing Lock clears them.
 */
(function () {
  'use strict';

  const PG = window.PassGuard;
  if (!PG) return;

  const $ = PG.$;
  const $$ = PG.$$;

  const setupPanel = $('#vault-setup');
  const lockedPanel = $('#vault-locked');
  const unlockedPanel = $('#vault-unlocked');
  const unsupportedPanel = $('#vault-unsupported');
  if (!setupPanel || !lockedPanel || !unlockedPanel || !unsupportedPanel) return;

  /* ------------------------------------------------------------------ *
   * Constants
   * ------------------------------------------------------------------ */
  const STORAGE_KEY = 'passguard.vault.v1';
  const VAULT_VERSION = 1;
  const KDF_NAME = 'PBKDF2-SHA256';
  const CIPHER_NAME = 'AES-256-GCM';
  const KDF_ITERATIONS = 310000;
  const MIN_ITERATIONS = 100000;
  const MAX_ITERATIONS = 2000000;
  const SALT_BYTES = 16;
  const IV_BYTES = 12;
  const MIN_MASTER_LENGTH = 8;
  const MAX_ENTRIES = 500;
  const MAX_PASSWORD_LENGTH = 512;
  const MAX_SITE_LENGTH = 120;
  const MAX_USERNAME_LENGTH = 200;
  const MAX_NOTES_LENGTH = 500;
  const AAD_TEXT = 'PassGuardVault:v1';

  const encoder = typeof TextEncoder === 'function' ? new TextEncoder() : null;
  const decoder = typeof TextDecoder === 'function' ? new TextDecoder() : null;
  const AAD = encoder ? encoder.encode(AAD_TEXT) : null;
  const cryptoReady = Boolean(
    window.crypto &&
      window.crypto.subtle &&
      typeof window.crypto.subtle.importKey === 'function' &&
      typeof window.crypto.subtle.deriveKey === 'function' &&
      typeof window.crypto.subtle.encrypt === 'function' &&
      typeof window.crypto.subtle.decrypt === 'function' &&
      typeof window.crypto.getRandomValues === 'function' &&
      encoder &&
      decoder
  );

  const els = {
    setup: setupPanel,
    locked: lockedPanel,
    unlocked: unlockedPanel,
    unsupported: unsupportedPanel,
    setupForm: $('#vault-setup-form'),
    master: $('#vault-master'),
    masterConfirm: $('#vault-master-confirm'),
    setupError: $('#vault-setup-error'),
    createBtn: $('#vault-create-btn'),
    unlockForm: $('#vault-unlock-form'),
    unlockPassword: $('#vault-unlock-password'),
    unlockError: $('#vault-unlock-error'),
    unlockBtn: $('#vault-unlock-btn'),
    resetBtn: $('#vault-reset-btn'),
    stateChip: $('#vault-state-chip'),
    heroChip: $('#vault-hero-chip'),
    pendingNote: $('#vault-pending-note'),
    pendingText: $('#vault-pending-text'),
    lockBtn: $('#vault-lock-btn'),
    addBtn: $('#vault-add-btn'),
    eraseBtn: $('#vault-erase-btn'),
    search: $('#vault-search'),
    count: $('#vault-count'),
    list: $('#vault-list'),
    empty: $('#vault-empty'),
    emptyTitle: $('#vault-empty-title'),
    emptyCopy: $('#vault-empty-copy'),
    emptyAddBtn: $('#vault-empty-add-btn'),
    entryFormWrap: $('#vault-entry-form-wrap'),
    entryForm: $('#vault-entry-form'),
    entryHeading: $('#vault-entry-heading'),
    entryId: $('#vault-entry-id'),
    site: $('#vault-site'),
    username: $('#vault-username'),
    password: $('#vault-password'),
    notes: $('#vault-notes'),
    entryError: $('#vault-entry-error'),
    saveEntryBtn: $('#vault-save-entry'),
    cancelEditBtn: $('#vault-cancel-edit')
  };

  if (!els.setupForm || !els.unlockForm || !els.list) return;

  const passwordToggles = $$('[data-toggle-password]');

  const state = {
    status: 'empty', // empty | locked | unlocked | corrupt | unsupported
    envelope: null,
    key: null,
    salt: null,
    iterations: KDF_ITERATIONS,
    entries: [],
    revealed: new Set(),
    editingId: null,
    activeRequestId: null,
    pending: null,
    search: '',
    saving: false
  };

  /* ------------------------------------------------------------------ *
   * Generic helpers
   * ------------------------------------------------------------------ */
  function storageAvailable() {
    try {
      const probe = '__passguard_vault_probe__';
      window.localStorage.setItem(probe, '1');
      window.localStorage.removeItem(probe);
      return true;
    } catch (error) {
      return false;
    }
  }

  const storageReady = storageAvailable();

  function setText(node, text) {
    if (node) node.textContent = text;
  }

  function showError(node, message) {
    if (!node) return;
    node.textContent = message;
    node.hidden = false;
  }

  function hideError(node) {
    if (!node) return;
    node.hidden = true;
    node.textContent = '';
  }

  function emit(name, detail) {
    if (typeof CustomEvent !== 'function') return;
    document.dispatchEvent(new CustomEvent(name, { detail: detail || {} }));
  }

  function createId() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    const random = new Uint32Array(2);
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      window.crypto.getRandomValues(random);
    } else {
      random[0] = Math.floor(Math.random() * 0xffffffff);
      random[1] = Math.floor(Math.random() * 0xffffffff);
    }
    return (
      Date.now().toString(36) +
      '-' +
      random[0].toString(36) +
      random[1].toString(36)
    );
  }

  function setBusy(button, busy) {
    if (!button) return;
    button.disabled = Boolean(busy);
    button.setAttribute('aria-busy', busy ? 'true' : 'false');
    button.classList.toggle('is-busy', Boolean(busy));
  }

  function clearPasswordToggle(buttonId) {
    const button = document.getElementById(buttonId);
    if (!button) return;
    const input = document.getElementById(button.getAttribute('data-toggle-password'));
    if (input) input.type = 'password';
    const use = button.querySelector('use');
    if (use) use.setAttribute('href', '#i-eye');
    button.setAttribute('aria-pressed', 'false');
    button.setAttribute('aria-label', 'Show password');
  }

  function clearSensitiveInputs() {
    [els.master, els.masterConfirm, els.unlockPassword, els.password].forEach((input) => {
      if (input) input.value = '';
    });
    [els.site, els.username, els.notes].forEach((input) => {
      if (input) input.value = '';
    });
    if (els.entryId) els.entryId.value = '';
    clearPasswordToggle('vault-master-toggle');
    clearPasswordToggle('vault-master-confirm-toggle');
    clearPasswordToggle('vault-unlock-toggle');
    clearPasswordToggle('vault-password-toggle');
    hideError(els.setupError);
    hideError(els.unlockError);
    hideError(els.entryError);
  }

  function formatDate(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value || '');
    return PG.formatDateTime(date);
  }

  function formatRelative(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '';
    return PG.formatRelativeTime(date);
  }

  /* ------------------------------------------------------------------ *
   * Base64 / byte helpers
   * ------------------------------------------------------------------ */
  function randomBytes(length) {
    const bytes = new Uint8Array(length);
    window.crypto.getRandomValues(bytes);
    return bytes;
  }

  function bytesToBase64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let index = 0; index < bytes.length; index += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(index, index + chunk));
    }
    return window.btoa(binary);
  }

  function base64ToBytes(text) {
    const binary = window.atob(String(text || ''));
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  }

  /* ------------------------------------------------------------------ *
   * Crypto
   * ------------------------------------------------------------------ */
  function vaultError(code, message) {
    const error = new Error(message);
    error.code = code;
    return error;
  }

  async function deriveKey(masterPassword, salt, iterations) {
    const material = await window.crypto.subtle.importKey(
      'raw',
      encoder.encode(masterPassword),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return window.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: iterations,
        hash: 'SHA-256'
      },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptEntries(entries, key, salt, iterations) {
    const iv = randomBytes(IV_BYTES);
    const payload = {
      version: VAULT_VERSION,
      entries: entries,
      updatedAt: new Date().toISOString()
    };
    const plaintext = encoder.encode(JSON.stringify(payload));
    const ciphertext = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv, additionalData: AAD },
      key,
      plaintext
    );
    return {
      version: VAULT_VERSION,
      kdf: KDF_NAME,
      cipher: CIPHER_NAME,
      iterations: iterations,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
      updatedAt: new Date().toISOString()
    };
  }

  async function decryptEnvelope(envelope, masterPassword) {
    const salt = base64ToBytes(envelope.salt);
    const iv = base64ToBytes(envelope.iv);
    const ciphertext = base64ToBytes(envelope.ciphertext);
    const iterations = Number(envelope.iterations);

    if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || ciphertext.length < 16) {
      throw vaultError('corrupt', 'The vault data is damaged and cannot be opened.');
    }

    const key = await deriveKey(masterPassword, salt, iterations);
    let plaintext = null;
    try {
      plaintext = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv, additionalData: AAD },
        key,
        ciphertext
      );
    } catch (error) {
      throw vaultError(
        'wrong-password',
        'Incorrect master password, or the vault data is damaged.'
      );
    }

    let payload = null;
    try {
      payload = JSON.parse(decoder.decode(plaintext));
    } catch (error) {
      throw vaultError('corrupt', 'The decrypted vault data is not valid.');
    }

    if (!payload || !Array.isArray(payload.entries)) {
      throw vaultError('corrupt', 'The decrypted vault data is not valid.');
    }

    return {
      key: key,
      salt: salt,
      iterations: iterations,
      entries: normalizeEntries(payload.entries)
    };
  }

  /* ------------------------------------------------------------------ *
   * Vault record validation and persistence
   * ------------------------------------------------------------------ */
  function isValidEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object') return false;
    if (envelope.version !== VAULT_VERSION) return false;
    if (envelope.kdf !== KDF_NAME || envelope.cipher !== CIPHER_NAME) return false;

    const iterations = Number(envelope.iterations);
    if (
      !Number.isInteger(iterations) ||
      iterations < MIN_ITERATIONS ||
      iterations > MAX_ITERATIONS
    ) {
      return false;
    }

    try {
      if (base64ToBytes(envelope.salt).length !== SALT_BYTES) return false;
      if (base64ToBytes(envelope.iv).length !== IV_BYTES) return false;
      if (base64ToBytes(envelope.ciphertext).length < 16) return false;
    } catch (error) {
      return false;
    }
    return true;
  }

  function readStoredVault() {
    if (!cryptoReady || !storageReady) {
      return { status: 'unsupported', envelope: null };
    }

    let raw = null;
    try {
      raw = window.localStorage.getItem(STORAGE_KEY);
    } catch (error) {
      return { status: 'unsupported', envelope: null };
    }
    if (!raw) return { status: 'empty', envelope: null };

    let envelope = null;
    try {
      envelope = JSON.parse(raw);
    } catch (error) {
      return { status: 'corrupt', envelope: null };
    }

    if (!isValidEnvelope(envelope)) {
      return { status: 'corrupt', envelope: null };
    }
    return { status: 'locked', envelope: envelope };
  }

  function detectStatus() {
    const stored = readStoredVault();
    state.envelope = stored.envelope || null;
    state.status = stored.status;
    if (state.status !== 'unlocked') {
      state.key = null;
      state.salt = null;
      state.entries = [];
      state.revealed.clear();
    }
    return state.status;
  }

  async function persistEntries(nextEntries) {
    if (!state.key || !state.salt) {
      throw vaultError('locked', 'Unlock the vault before saving changes.');
    }
    if (!storageReady) {
      throw vaultError('storage', 'Browser storage is unavailable.');
    }
    const envelope = await encryptEntries(
      nextEntries,
      state.key,
      state.salt,
      state.iterations
    );
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
    } catch (error) {
      throw vaultError(
        'storage',
        'The browser could not store the encrypted vault. Check available storage and try again.'
      );
    }
    state.envelope = envelope;
    state.entries = nextEntries;
    return envelope;
  }

  /* ------------------------------------------------------------------ *
   * Entry normalization
   * ------------------------------------------------------------------ */
  function parseDate(value) {
    const date = new Date(String(value || ''));
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function sanitizeEntry(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;

    const site = typeof raw.site === 'string' ? raw.site.trim().slice(0, MAX_SITE_LENGTH) : '';
    const password = typeof raw.password === 'string' ? raw.password : '';
    if (!site || !password || password.length > MAX_PASSWORD_LENGTH) return null;

    const username =
      typeof raw.username === 'string'
        ? raw.username.trim().slice(0, MAX_USERNAME_LENGTH)
        : '';
    const notes =
      typeof raw.notes === 'string' ? raw.notes.trim().slice(0, MAX_NOTES_LENGTH) : '';
    const created = parseDate(raw.created_at);
    const updated = parseDate(raw.updated_at) || created || new Date();
    const id =
      typeof raw.id === 'string' && raw.id.trim()
        ? raw.id.trim().slice(0, 80)
        : createId();

    return {
      id: id,
      site: site,
      username: username,
      password: password,
      notes: notes,
      created_at: (created || updated).toISOString(),
      updated_at: updated.toISOString()
    };
  }

  function normalizeEntries(entries) {
    const normalized = [];
    for (const item of entries) {
      const entry = sanitizeEntry(item);
      if (entry) normalized.push(entry);
      if (normalized.length >= MAX_ENTRIES) break;
    }
    return normalized;
  }

  /* ------------------------------------------------------------------ *
   * Rendering helpers
   * ------------------------------------------------------------------ */
  function setChip(node, label, className) {
    if (!node) return;
    node.textContent = label;
    node.className = 'chip ' + className;
  }

  function updateStatusChip() {
    if (state.status === 'unlocked') {
      setChip(els.stateChip, 'Unlocked', 'chip-live');
      setChip(els.heroChip, 'Unlocked in this tab', 'chip-live');
    } else if (state.status === 'locked') {
      setChip(els.stateChip, 'Locked', 'chip-amber');
      setChip(els.heroChip, 'Browser-local', 'chip-muted');
    } else if (state.status === 'empty') {
      setChip(els.stateChip, 'Not set up', 'chip-muted');
      setChip(els.heroChip, 'Browser-local', 'chip-muted');
    } else if (state.status === 'corrupt') {
      setChip(els.stateChip, 'Needs reset', 'chip-weak');
      setChip(els.heroChip, 'Vault unreadable', 'chip-weak');
    } else {
      setChip(els.stateChip, 'Unavailable', 'chip-weak');
      setChip(els.heroChip, 'Unavailable', 'chip-weak');
    }
  }

  function updatePendingNote() {
    if (!els.pendingNote) return;
    if (!state.pending || state.status === 'unlocked') {
      els.pendingNote.hidden = true;
      return;
    }

    let message =
      state.pending.source === 'generator'
        ? 'A generated password is waiting.'
        : 'A password from the analyzer is waiting.';
    if (state.status === 'empty') {
      message += ' Create your vault to save it.';
    } else if (state.status === 'locked') {
      message += ' Unlock your vault to save it.';
    } else if (state.status === 'corrupt') {
      message += ' The existing vault is unreadable, so it cannot be saved there.';
    } else {
      message += ' This browser cannot use the encrypted vault.';
    }
    setText(els.pendingText, message);
    els.pendingNote.hidden = false;
  }

  function buildIconButton(action, iconName, label, extraClass) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'icon-btn vault-icon-btn' + (extraClass ? ' ' + extraClass : '');
    button.setAttribute('data-action', action);
    button.setAttribute('aria-label', label);
    button.title = label;
    button.appendChild(PG.createIcon(iconName, 'icon icon-sm'));
    return button;
  }

  function buildEntry(entry) {
    const item = document.createElement('article');
    item.className = 'vault-item';
    item.dataset.entryId = entry.id;

    const avatar = document.createElement('div');
    avatar.className = 'vault-avatar';
    avatar.setAttribute('aria-hidden', 'true');
    avatar.textContent = (Array.from(entry.site)[0] || '?').toUpperCase();
    item.appendChild(avatar);

    const main = document.createElement('div');
    main.className = 'vault-item-main';

    const head = document.createElement('div');
    head.className = 'vault-item-head';
    const title = document.createElement('strong');
    title.className = 'vault-site';
    title.textContent = entry.site;
    head.appendChild(title);

    const updated = document.createElement('time');
    updated.className = 'vault-updated';
    updated.setAttribute('datetime', entry.updated_at);
    updated.setAttribute('data-utc', entry.updated_at);
    updated.textContent = formatRelative(entry.updated_at);
    updated.title = formatDate(entry.updated_at);
    head.appendChild(updated);
    main.appendChild(head);

    const usernameRow = document.createElement('div');
    usernameRow.className = 'vault-username-row';
    const username = document.createElement('span');
    username.className = 'vault-username';
    username.textContent = entry.username || 'No username saved';
    if (!entry.username) username.classList.add('is-empty');
    usernameRow.appendChild(username);
    if (entry.username) {
      const copyUser = buildIconButton(
        'copy-username',
        'copy',
        'Copy username for ' + entry.site,
        'vault-inline-icon'
      );
      usernameRow.appendChild(copyUser);
    }
    main.appendChild(usernameRow);

    const secretRow = document.createElement('div');
    secretRow.className = 'vault-secret-row';
    const secret = document.createElement('span');
    secret.className = 'vault-secret mono';
    const revealed = state.revealed.has(entry.id);
    secret.textContent = revealed ? entry.password : '••••••••••••';
    secret.setAttribute('aria-hidden', revealed ? 'false' : 'true');
    secretRow.appendChild(secret);

    const reveal = buildIconButton(
      'reveal',
      revealed ? 'eye-off' : 'eye',
      (revealed ? 'Hide' : 'Show') + ' password for ' + entry.site,
      revealed ? 'is-active' : ''
    );
    reveal.setAttribute('aria-pressed', revealed ? 'true' : 'false');
    secretRow.appendChild(reveal);

    const copy = buildIconButton(
      'copy-password',
      'copy',
      'Copy password for ' + entry.site
    );
    secretRow.appendChild(copy);
    main.appendChild(secretRow);

    if (entry.notes) {
      const notes = document.createElement('p');
      notes.className = 'vault-notes';
      notes.textContent = entry.notes;
      main.appendChild(notes);
    }

    item.appendChild(main);

    const actions = document.createElement('div');
    actions.className = 'vault-item-actions';
    actions.appendChild(buildIconButton('edit', 'edit', 'Edit password for ' + entry.site));
    actions.appendChild(buildIconButton('delete', 'trash', 'Delete password for ' + entry.site));
    item.appendChild(actions);

    return item;
  }

  function renderEntries() {
    if (!els.list) return;
    els.list.replaceChildren();

    const query = state.search.trim().toLowerCase();
    const filtered = query
      ? state.entries.filter((entry) => {
          return (
            entry.site.toLowerCase().includes(query) ||
            entry.username.toLowerCase().includes(query)
          );
        })
      : state.entries;

    if (!state.entries.length) {
      els.empty.hidden = false;
      setText(els.emptyTitle, 'No passwords saved yet.');
      setText(
        els.emptyCopy,
        'Add a generated or analyzed password. It will be encrypted in this browser before it is stored.'
      );
      if (els.emptyAddBtn) els.emptyAddBtn.hidden = false;
      return;
    }

    if (!filtered.length) {
      els.empty.hidden = false;
      setText(els.emptyTitle, 'No saved passwords match.');
      setText(els.emptyCopy, 'Try a different site or username search.');
      if (els.emptyAddBtn) els.emptyAddBtn.hidden = true;
      return;
    }

    els.empty.hidden = true;
    const fragment = document.createDocumentFragment();
    for (const entry of filtered) {
      fragment.appendChild(buildEntry(entry));
    }
    els.list.appendChild(fragment);
  }

  function renderUnlocked() {
    els.unlocked.hidden = false;
    els.lockBtn.hidden = false;
    setText(els.count, String(state.entries.length));
    if (els.search) {
      els.search.disabled = state.entries.length === 0;
      els.search.value = state.search;
    }
    renderEntries();
  }

  function render() {
    updateStatusChip();
    updatePendingNote();

    const unsupported = state.status === 'unsupported';
    const empty = state.status === 'empty';
    const locked = state.status === 'locked';
    const corrupt = state.status === 'corrupt';
    const unlocked = state.status === 'unlocked';

    els.unsupported.hidden = !unsupported;
    els.setup.hidden = !empty;
    els.locked.hidden = !(locked || corrupt);
    els.unlocked.hidden = !unlocked;
    els.lockBtn.hidden = !unlocked;

    if (locked || corrupt) {
      els.unlockBtn.disabled = corrupt;
      if (corrupt) {
        showError(
          els.unlockError,
          'The encrypted vault data is unreadable. It may have been modified or damaged. Erase it to start over; saved passwords cannot be recovered.'
        );
      } else {
        hideError(els.unlockError);
      }
    } else {
      els.unlockBtn.disabled = false;
      hideError(els.unlockError);
    }

    if (empty) {
      hideError(els.setupError);
    }

    if (unlocked) {
      renderUnlocked();
    } else {
      els.list.replaceChildren();
      if (els.search) els.search.value = '';
      if (els.entryFormWrap) els.entryFormWrap.hidden = true;
      state.editingId = null;
      state.activeRequestId = null;
      state.revealed.clear();
    }
  }

  /* ------------------------------------------------------------------ *
   * Entry form
   * ------------------------------------------------------------------ */
  function openEntryForm(entry, options) {
    if (state.status !== 'unlocked') return;
    const config = options || {};

    state.editingId = entry ? entry.id : null;
    state.activeRequestId = config.requestId || null;

    if (els.entryId) els.entryId.value = entry ? entry.id : '';
    if (els.site) els.site.value = entry ? entry.site : '';
    if (els.username) els.username.value = entry ? entry.username : '';
    if (els.password) {
      els.password.value = entry ? entry.password : config.password || '';
      els.password.type = 'password';
    }
    if (els.notes) els.notes.value = entry ? entry.notes : '';
    if (els.entryHeading) {
      els.entryHeading.textContent = entry ? 'Edit saved password' : 'Add a password';
    }
    hideError(els.entryError);
    clearPasswordToggle('vault-password-toggle');
    els.entryFormWrap.hidden = false;

    if (config.scroll !== false) {
      els.entryFormWrap.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    window.setTimeout(() => {
      if (els.site) els.site.focus({ preventScroll: true });
    }, 40);
  }

  function closeEntryForm(options) {
    const config = options || {};
    if (els.entryFormWrap) els.entryFormWrap.hidden = true;
    if (els.entryForm) els.entryForm.reset();
    if (els.entryId) els.entryId.value = '';
    if (els.password) els.password.value = '';
    if (els.password) els.password.type = 'password';
    hideError(els.entryError);
    clearPasswordToggle('vault-password-toggle');
    state.editingId = null;
    if (!config.keepRequest) state.activeRequestId = null;
  }

  function consumePending() {
    if (!state.pending || state.status !== 'unlocked') {
      updatePendingNote();
      return false;
    }
    const pending = state.pending;
    state.pending = null;
    updatePendingNote();
    openEntryForm(null, {
      password: pending.password,
      requestId: pending.requestId,
      scroll: false
    });
    return true;
  }

  function handleListClick(event) {
    const button = event.target.closest('[data-action]');
    if (!button) return;
    const item = button.closest('.vault-item');
    if (!item) return;
    const entry = state.entries.find((candidate) => candidate.id === item.dataset.entryId);
    if (!entry) return;

    const action = button.getAttribute('data-action');
    if (action === 'reveal') {
      if (state.revealed.has(entry.id)) state.revealed.delete(entry.id);
      else state.revealed.add(entry.id);
      renderEntries();
      const nextButton = Array.from(els.list.querySelectorAll('[data-action="reveal"]')).find(
        (candidate) => candidate.closest('.vault-item').dataset.entryId === entry.id
      );
      if (nextButton) nextButton.focus();
      return;
    }

    if (action === 'copy-password') {
      copySecret(entry.password, 'Password copied', entry.site);
      return;
    }

    if (action === 'copy-username') {
      if (entry.username) copySecret(entry.username, 'Username copied', entry.site);
      return;
    }

    if (action === 'edit') {
      openEntryForm(entry);
      return;
    }

    if (action === 'delete') {
      deleteEntry(entry);
    }
  }

  async function copySecret(value, title, site) {
    const copied = await PG.copyText(value);
    if (copied) {
      PG.toast(
        'Clipboard contents are shared with other apps on this device. Clear it when you are done.',
        'success',
        title + (site ? ' for ' + site : '')
      );
    } else {
      PG.toast('The browser blocked clipboard access. Select the value and copy it manually.', 'error', 'Copy failed');
    }
  }

  async function deleteEntry(entry) {
    if (state.saving) return;
    const confirmed = await PG.confirmDialog({
      title: 'Delete this saved password?',
      message:
        '“' +
        entry.site +
        '” will be removed from your encrypted vault. This cannot be undone.',
      confirmLabel: 'Delete password',
      cancelLabel: 'Keep it',
      danger: true
    });
    if (!confirmed) return;

    state.saving = true;
    try {
      const nextEntries = state.entries.filter((candidate) => candidate.id !== entry.id);
      await persistEntries(nextEntries);
      if (state.editingId === entry.id) closeEntryForm();
      render();
      PG.toast('The saved password was removed from this browser.', 'success', 'Entry deleted');
    } catch (error) {
      PG.toast(error.message || 'Could not delete the saved password.', 'error', 'Delete failed');
    } finally {
      state.saving = false;
    }
  }

  async function handleSaveEntry(event) {
    event.preventDefault();
    if (state.saving || state.status !== 'unlocked') return;

    const site = els.site ? els.site.value.trim() : '';
    const username = els.username ? els.username.value.trim() : '';
    const password = els.password ? els.password.value : '';
    const notes = els.notes ? els.notes.value.trim() : '';

    if (!site) {
      showError(els.entryError, 'Enter a site or service name.');
      if (els.site) els.site.focus();
      return;
    }
    if (!password) {
      showError(els.entryError, 'Enter a password to save.');
      if (els.password) els.password.focus();
      return;
    }
    if (password.length > MAX_PASSWORD_LENGTH) {
      showError(els.entryError, 'Passwords are limited to 512 characters in this vault.');
      return;
    }
    if (!state.editingId && state.entries.length >= MAX_ENTRIES) {
      showError(els.entryError, 'This vault is full. Delete an entry before adding another.');
      return;
    }

    const existing = state.editingId
      ? state.entries.find((entry) => entry.id === state.editingId)
      : null;
    if (state.editingId && !existing) {
      showError(els.entryError, 'That entry no longer exists.');
      return;
    }

    const now = new Date().toISOString();
    const entry = {
      id: existing ? existing.id : createId(),
      site: site.slice(0, MAX_SITE_LENGTH),
      username: username.slice(0, MAX_USERNAME_LENGTH),
      password: password,
      notes: notes.slice(0, MAX_NOTES_LENGTH),
      created_at: existing ? existing.created_at : now,
      updated_at: now
    };
    const nextEntries = existing
      ? state.entries.map((candidate) => (candidate.id === entry.id ? entry : candidate))
      : [entry, ...state.entries];

    const requestId = state.activeRequestId;
    state.saving = true;
    setBusy(els.saveEntryBtn, true);
    hideError(els.entryError);

    try {
      await persistEntries(nextEntries);
      closeEntryForm();
      render();
      PG.toast(
        'Only ciphertext is stored in this browser. The master password is never saved.',
        'success',
        existing ? 'Password updated' : 'Password saved to vault'
      );
      if (requestId) {
        emit('pg:vault-entry-saved', {
          requestId: requestId,
          entryId: entry.id
        });
      }
    } catch (error) {
      showError(
        els.entryError,
        error.message || 'Could not encrypt and save this password.'
      );
    } finally {
      state.saving = false;
      setBusy(els.saveEntryBtn, false);
    }
  }

  /* ------------------------------------------------------------------ *
   * Setup / unlock / lock / reset
   * ------------------------------------------------------------------ */
  async function handleSetup(event) {
    event.preventDefault();
    if (!cryptoReady || !storageReady || state.status !== 'empty') return;

    const master = els.master ? els.master.value : '';
    const confirmation = els.masterConfirm ? els.masterConfirm.value : '';
    if (master.length < MIN_MASTER_LENGTH) {
      showError(
        els.setupError,
        'Use at least ' + MIN_MASTER_LENGTH + ' characters. A long passphrase is best.'
      );
      if (els.master) els.master.focus();
      return;
    }
    if (master !== confirmation) {
      showError(els.setupError, 'The master passwords do not match.');
      if (els.masterConfirm) els.masterConfirm.focus();
      return;
    }

    setBusy(els.createBtn, true);
    hideError(els.setupError);
    try {
      const salt = randomBytes(SALT_BYTES);
      const key = await deriveKey(master, salt, KDF_ITERATIONS);
      const envelope = await encryptEntries([], key, salt, KDF_ITERATIONS);
      try {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
      } catch (error) {
        throw vaultError(
          'storage',
          'The browser could not store the encrypted vault. Check available storage and try again.'
        );
      }

      state.envelope = envelope;
      state.key = key;
      state.salt = salt;
      state.iterations = KDF_ITERATIONS;
      state.entries = [];
      state.revealed.clear();
      state.status = 'unlocked';
      clearSensitiveInputs();
      render();
      PG.toast(
        'Your vault is encrypted with AES-256-GCM. The master password was never stored.',
        'success',
        'Vault created'
      );
      consumePending();
    } catch (error) {
      showError(
        els.setupError,
        error.message || 'Could not create the encrypted vault.'
      );
    } finally {
      setBusy(els.createBtn, false);
    }
  }

  async function handleUnlock(event) {
    event.preventDefault();
    if (!cryptoReady || !storageReady || state.status !== 'locked' || !state.envelope) {
      return;
    }

    const master = els.unlockPassword ? els.unlockPassword.value : '';
    if (!master) {
      showError(els.unlockError, 'Enter your master password.');
      if (els.unlockPassword) els.unlockPassword.focus();
      return;
    }

    setBusy(els.unlockBtn, true);
    hideError(els.unlockError);
    try {
      const result = await decryptEnvelope(state.envelope, master);
      state.key = result.key;
      state.salt = result.salt;
      state.iterations = result.iterations;
      state.entries = result.entries;
      state.revealed.clear();
      state.status = 'unlocked';
      if (els.unlockPassword) els.unlockPassword.value = '';
      clearPasswordToggle('vault-unlock-toggle');
      render();
      PG.toast(
        'Decrypted passwords exist only in this tab. The vault locks when you leave it.',
        'success',
        'Vault unlocked'
      );
      consumePending();
    } catch (error) {
      const message =
        error && error.code === 'wrong-password'
          ? 'Incorrect master password, or the vault data is damaged. Nothing was changed.'
          : error && error.message
            ? error.message
            : 'The vault could not be unlocked.';
      showError(els.unlockError, message);
      if (els.unlockPassword) {
        els.unlockPassword.focus();
        els.unlockPassword.select();
      }
    } finally {
      setBusy(els.unlockBtn, false);
    }
  }

  function lock(options) {
    const config = Object.assign({ silent: false, clearPending: true }, options || {});
    const wasUnlocked = state.status === 'unlocked';

    state.key = null;
    state.salt = null;
    state.entries = [];
    state.revealed.clear();
    state.editingId = null;
    state.activeRequestId = null;
    state.saving = false;
    closeEntryForm();
    clearSensitiveInputs();
    els.list.replaceChildren();
    if (config.clearPending) state.pending = null;

    detectStatus();
    if (state.status === 'unlocked') {
      // Defensive: detectStatus should never report unlocked without a key.
      state.status = state.envelope ? 'locked' : 'empty';
    }
    render();

    if (wasUnlocked && !config.silent) {
      PG.toast(
        'Decrypted passwords and the derived key were cleared from memory.',
        'success',
        'Vault locked'
      );
    }
  }

  async function resetVault() {
    const confirmed = await PG.confirmDialog({
      title: 'Erase the encrypted vault?',
      message:
        'Every password saved in this browser will be permanently deleted. Your master password cannot recover them. This cannot be undone.',
      confirmLabel: 'Erase vault',
      cancelLabel: 'Keep my vault',
      danger: true
    });
    if (!confirmed) return;

    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch (error) {
      PG.toast('Browser storage could not be changed.', 'error', 'Reset failed');
      return;
    }

    state.envelope = null;
    state.key = null;
    state.salt = null;
    state.entries = [];
    state.revealed.clear();
    state.pending = null;
    state.status = 'empty';
    state.search = '';
    closeEntryForm();
    clearSensitiveInputs();
    els.list.replaceChildren();
    render();
    PG.toast(
      'The encrypted vault was removed from this browser. There is no server copy to recover.',
      'success',
      'Vault erased'
    );
  }

  /* ------------------------------------------------------------------ *
   * Navigation bridge and events
   * ------------------------------------------------------------------ */
  function requestSave(password, options) {
    if (typeof password !== 'string' || password.length === 0) {
      PG.toast('There is no password to save yet.', 'warning', 'Nothing to save');
      return null;
    }
    const config = options || {};
    const requestId = createId();
    state.pending = {
      password: password,
      source: config.source || 'manual',
      requestId: requestId
    };

    if (PG.router && typeof PG.router.navigate === 'function') {
      PG.router.navigate('vault');
    } else {
      window.location.hash = '#/vault';
    }
    return requestId;
  }

  function onShow() {
    if (state.status === 'unsupported' && cryptoReady && storageReady) {
      detectStatus();
    }
    if (state.status !== 'unlocked') {
      detectStatus();
    }
    render();
    if (state.status === 'unlocked') {
      consumePending();
    }
  }

  function onHide() {
    state.pending = null;
    if (state.status === 'unlocked') {
      lock({ silent: true, clearPending: true });
      return;
    }
    closeEntryForm();
    clearSensitiveInputs();
    updatePendingNote();
    render();
  }

  function handlePasswordToggle(event) {
    const button = event.currentTarget;
    const target = document.getElementById(button.getAttribute('data-toggle-password'));
    if (!target) return;
    const show = target.type === 'password';
    target.type = show ? 'text' : 'password';
    button.setAttribute('aria-pressed', show ? 'true' : 'false');
    button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    const use = button.querySelector('use');
    if (use) use.setAttribute('href', show ? '#i-eye-off' : '#i-eye');
    target.focus({ preventScroll: true });
  }

  els.setupForm.addEventListener('submit', handleSetup);
  els.unlockForm.addEventListener('submit', handleUnlock);
  if (els.createBtn) els.createBtn.addEventListener('click', (event) => event.stopPropagation());
  if (els.unlockBtn) els.unlockBtn.addEventListener('click', (event) => event.stopPropagation());
  if (els.resetBtn) els.resetBtn.addEventListener('click', resetVault);
  if (els.eraseBtn) els.eraseBtn.addEventListener('click', resetVault);
  if (els.lockBtn) els.lockBtn.addEventListener('click', () => lock({ silent: false }));
  if (els.addBtn) {
    els.addBtn.addEventListener('click', () => openEntryForm(null));
  }
  if (els.emptyAddBtn) {
    els.emptyAddBtn.addEventListener('click', () => openEntryForm(null));
  }
  if (els.cancelEditBtn) {
    els.cancelEditBtn.addEventListener('click', () => closeEntryForm());
  }
  if (els.entryForm) els.entryForm.addEventListener('submit', handleSaveEntry);
  if (els.list) els.list.addEventListener('click', handleListClick);
  if (els.search) {
    els.search.addEventListener('input', () => {
      state.search = els.search.value;
      renderEntries();
    });
  }
  for (const button of passwordToggles) {
    button.addEventListener('click', handlePasswordToggle);
  }

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (els.entryFormWrap && !els.entryFormWrap.hidden) {
      event.preventDefault();
      closeEntryForm();
      if (els.addBtn) els.addBtn.focus();
    }
  });

  window.addEventListener('storage', (event) => {
    if (event.key !== STORAGE_KEY) return;
    if (state.status === 'unlocked') {
      lock({ silent: true, clearPending: false });
    } else {
      detectStatus();
      render();
    }
  });

  /* ------------------------------------------------------------------ *
   * Initial paint
   * ------------------------------------------------------------------ */
  detectStatus();
  render();

  PG.vault = {
    STORAGE_KEY: STORAGE_KEY,
    requestSave: requestSave,
    onShow: onShow,
    onHide: onHide,
    lock: lock,
    isUnlocked: () => state.status === 'unlocked',
    getEntryCount: () => state.entries.length,
    getStatus: () => state.status
  };
})();
