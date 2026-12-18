/*
 * PassGuard generator UI
 * ----------------------
 * Two local-only generation modes powered by crypto.getRandomValues:
 *
 *   Mode A - Random password (8-64 chars, category toggles, guaranteed
 *            inclusion of every selected category, optional ambiguous-char
 *            exclusion, unbiased Fisher-Yates shuffle).
 *   Mode B - Diceware-style passphrase (3-8 words from the bundled 512-word
 *            pool, separator + capitalization + number/symbol extras).
 *
 * No generated secret is ever logged or transmitted. Clicking "Analyze this
 * password" hands the value to the local analyzer UI, and "Save to vault"
 * encrypts it in this browser only when you choose to.
 */
(function () {
  'use strict';

  const PG = window.PassGuard;
  if (!PG) return;

  const $ = PG.$;
  const $$ = PG.$$;

  /* ------------------------------------------------------------------ *
   * Elements
   * ------------------------------------------------------------------ */
  const generatorOutput = $('.generator-output');
  const generatedValue = $('#generated-value');
  const entropyChip = $('#gen-entropy');
  const generateBtn = $('#generate-btn');
  const copyBtn = $('#copy-btn');
  const copyBtnLabel = $('#copy-btn-label');
  const saveVaultBtn = $('#save-generated-vault-btn');
  const analyzeBtn = $('#analyze-generated-btn');
  const recommendation = $('#gen-recommendation');
  const recommendationText = $('#gen-recommendation-text');

  const tabRandom = $('#tab-random');
  const tabPassphrase = $('#tab-passphrase');
  const panelRandom = $('#panel-random');
  const panelPassphrase = $('#panel-passphrase');
  const tabHint = $('#gen-tab-hint');

  const lengthInput = $('#gen-length');
  const lengthValue = $('#gen-length-value');
  const lengthHint = $('#gen-length-hint');
  const wordsInput = $('#phrase-words');
  const wordsValue = $('#phrase-words-value');
  const separatorRadios = $$('input[name="separator"]');

  const upperInput = $('#opt-uppercase');
  const lowerInput = $('#opt-lowercase');
  const numberInput = $('#opt-numbers');
  const symbolInput = $('#opt-symbols');
  const excludeAmbiguousInput = $('#opt-exclude-ambiguous');
  const capitalizeInput = $('#opt-capitalize');
  const appendNumberInput = $('#opt-append-number');
  const appendSymbolInput = $('#opt-append-symbol');
  const categoryError = $('#gen-category-error');

  if (!generatorOutput || !generatedValue || !generateBtn) return;

  /* ------------------------------------------------------------------ *
   * Character data
   * ------------------------------------------------------------------ */
  const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const LOWER = 'abcdefghijklmnopqrstuvwxyz';
  const NUMBERS = '0123456789';
  const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/'; // 24 unambiguous ASCII symbols
  const AMBIGUOUS = new Set(['0', 'O', 'l', '1', 'I']);
  const PASSPHRASE_EXTRA_SYMBOLS = '!@#$%&*?'; // 8 memorable trailing symbols

  const PASSPHRASE_WORDS = Array.isArray(window.PG_WORDS) ? window.PG_WORDS : [];
  const WORD_COUNT = PASSPHRASE_WORDS.length;
  const WORD_BITS = WORD_COUNT > 0 ? Math.log2(WORD_COUNT) : 0;

  const CATEGORY_DEFS = [
    { key: 'upper', label: 'uppercase letters', pool: UPPER, input: upperInput },
    { key: 'lower', label: 'lowercase letters', pool: LOWER, input: lowerInput },
    { key: 'digit', label: 'numbers', pool: NUMBERS, input: numberInput },
    { key: 'symbol', label: 'symbols', pool: SYMBOLS, input: symbolInput }
  ].filter((item) => Boolean(item.input));

  const cryptoAvailable = Boolean(
    window.crypto && typeof window.crypto.getRandomValues === 'function'
  );

  const TAB_HINTS = {
    random: 'Balanced length and complexity',
    passphrase: 'Memorable, high-entropy word chains'
  };

  /* ------------------------------------------------------------------ *
   * State
   * ------------------------------------------------------------------ */
  const state = {
    mode: 'random',
    secret: '',
    entropyBits: 0,
    hasGenerated: false,
    copyTimer: null,
    vaultRequestId: null,
    vaultSaved: false
  };

  /* ------------------------------------------------------------------ *
   * Cryptographically secure random helpers
   * ------------------------------------------------------------------ */
  function secureRandomInt(maxExclusive) {
    if (!cryptoAvailable) {
      throw new Error('Secure randomness is unavailable in this browser.');
    }
    if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
      throw new RangeError('maxExclusive out of range');
    }
    // Rejection sampling removes modulo bias.
    const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    const buffer = new Uint32Array(1);
    let value;
    do {
      window.crypto.getRandomValues(buffer);
      value = buffer[0];
    } while (value >= limit);
    return value % maxExclusive;
  }

  function randomChar(pool) {
    return pool.charAt(secureRandomInt(pool.length));
  }

  function secureShuffle(items) {
    for (let index = items.length - 1; index > 0; index -= 1) {
      const swapIndex = secureRandomInt(index + 1);
      const temp = items[index];
      items[index] = items[swapIndex];
      items[swapIndex] = temp;
    }
    return items;
  }

  function randomTwoDigitNumber() {
    // Uniform integer from 10 to 99 (90 possibilities, ~6.49 bits).
    return String(10 + secureRandomInt(90));
  }

  /* ------------------------------------------------------------------ *
   * Formatting helpers
   * ------------------------------------------------------------------ */
  function clampInt(value, low, high, fallback) {
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(high, Math.max(low, parsed));
  }

  function formatBits(bits) {
    if (!Number.isFinite(bits)) return '0';
    if (bits >= 99.95) return String(Math.round(bits));
    return String(Math.round(bits * 10) / 10);
  }

  function setText(node, text) {
    if (node) node.textContent = text;
  }

  /* ------------------------------------------------------------------ *
   * Settings readers
   * ------------------------------------------------------------------ */
  function getLength() {
    return clampInt(lengthInput ? lengthInput.value : 20, 8, 64, 20);
  }

  function getWordCount() {
    return clampInt(wordsInput ? wordsInput.value : 6, 3, 8, 6);
  }

  function getSeparator() {
    const checked = separatorRadios.find((radio) => radio.checked);
    return checked ? checked.value : '-';
  }

  function filterAmbiguous(pool) {
    if (!excludeAmbiguousInput || !excludeAmbiguousInput.checked) return pool;
    return Array.from(pool)
      .filter((char) => !AMBIGUOUS.has(char))
      .join('');
  }

  function readRandomSettings() {
    const categories = CATEGORY_DEFS.map((def) => ({
      key: def.key,
      label: def.label,
      enabled: Boolean(def.input.checked),
      pool: filterAmbiguous(def.pool)
    })).filter((item) => item.enabled && item.pool.length > 0);

    const combinedPool = categories.map((item) => item.pool).join('');
    const length = getLength();

    return {
      length,
      categories,
      combinedPool,
      entropyBits: categories.length
        ? length * Math.log2(combinedPool.length)
        : 0
    };
  }

  function readPassphraseSettings() {
    const wordCount = getWordCount();
    const capitalize = Boolean(capitalizeInput && capitalizeInput.checked);
    const appendNumber = Boolean(appendNumberInput && appendNumberInput.checked);
    const appendSymbol = Boolean(appendSymbolInput && appendSymbolInput.checked);

    let entropyBits = wordCount * WORD_BITS;
    if (appendNumber) entropyBits += Math.log2(90);
    if (appendSymbol) entropyBits += Math.log2(PASSPHRASE_EXTRA_SYMBOLS.length);

    return {
      wordCount,
      separator: getSeparator(),
      capitalize,
      appendNumber,
      appendSymbol,
      entropyBits
    };
  }

  /* ------------------------------------------------------------------ *
   * Builders
   * ------------------------------------------------------------------ */
  function buildRandomPassword() {
    const settings = readRandomSettings();
    if (!settings.categories.length) return null;

    const chars = [];

    // Guarantee at least one character from every selected category.
    for (const category of settings.categories) {
      chars.push(randomChar(category.pool));
    }

    // Fill the remaining positions from the combined pool.
    while (chars.length < settings.length) {
      chars.push(randomChar(settings.combinedPool));
    }

    // Shuffle so guaranteed characters are not stuck at fixed positions.
    secureShuffle(chars);

    return {
      value: chars.slice(0, settings.length).join(''),
      entropyBits: settings.entropyBits
    };
  }

  function buildPassphrase() {
    if (WORD_COUNT === 0) return null;
    const settings = readPassphraseSettings();
    const chosen = [];

    for (let index = 0; index < settings.wordCount; index += 1) {
      let word = PASSPHRASE_WORDS[secureRandomInt(WORD_COUNT)];
      if (settings.capitalize) {
        word = word.charAt(0).toUpperCase() + word.slice(1);
      }
      chosen.push(word);
    }

    let value = chosen.join(settings.separator);

    if (settings.appendNumber) {
      value += settings.separator + randomTwoDigitNumber();
    }
    if (settings.appendSymbol) {
      value += randomChar(PASSPHRASE_EXTRA_SYMBOLS);
    }

    return {
      value,
      entropyBits: settings.entropyBits
    };
  }

  /* ------------------------------------------------------------------ *
   * Rendering
   * ------------------------------------------------------------------ */
  function resetCopyState() {
    if (state.copyTimer) {
      window.clearTimeout(state.copyTimer);
      state.copyTimer = null;
    }
    if (!copyBtn) return;
    copyBtn.classList.remove('is-success');
    const use = copyBtn.querySelector('use');
    if (use) use.setAttribute('href', '#i-copy');
    setText(copyBtnLabel, 'Copy');
  }

  function updateVaultButton() {
    if (!saveVaultBtn) return;
    saveVaultBtn.classList.toggle('is-success', state.vaultSaved);
    saveVaultBtn.replaceChildren();
    saveVaultBtn.appendChild(PG.createIcon(state.vaultSaved ? 'check' : 'lock', 'icon'));
    const span = document.createElement('span');
    span.textContent = state.vaultSaved ? 'Saved to vault' : 'Save to vault';
    saveVaultBtn.appendChild(span);
  }

  function resetVaultState() {
    state.vaultRequestId = null;
    state.vaultSaved = false;
    updateVaultButton();
  }

  function renderIdle() {
    generatorOutput.classList.add('is-empty');
    generatedValue.textContent = 'Choose your options and generate a secret.';
    setText(entropyChip, '— bits');
    if (copyBtn) copyBtn.disabled = true;
    if (saveVaultBtn) saveVaultBtn.disabled = true;
    if (analyzeBtn) analyzeBtn.disabled = true;
    resetCopyState();
    resetVaultState();
  }

  function renderGenerated() {
    generatorOutput.classList.remove('is-empty');
    generatedValue.textContent = state.secret;
    setText(entropyChip, '≈ ' + formatBits(state.entropyBits) + ' bits');
    if (copyBtn) copyBtn.disabled = false;
    if (saveVaultBtn) saveVaultBtn.disabled = false;
    if (analyzeBtn) analyzeBtn.disabled = false;
    resetCopyState();
    resetVaultState();
  }

  function generateSecret() {
    if (!cryptoAvailable) {
      PG.toast(
        'This browser does not expose crypto.getRandomValues, so secure generation is disabled.',
        'error',
        'Secure RNG unavailable'
      );
      return false;
    }

    let result = null;
    if (state.mode === 'passphrase') {
      result = buildPassphrase();
    } else {
      result = buildRandomPassword();
    }

    if (!result) return false;

    state.secret = result.value;
    state.entropyBits = result.entropyBits;
    state.hasGenerated = true;
    renderGenerated();
    return true;
  }

  /* ------------------------------------------------------------------ *
   * Slider, availability, and recommendation state
   * ------------------------------------------------------------------ */
  function updateRangeFill(input) {
    if (!input) return;
    const min = Number(input.min) || 0;
    const max = Number(input.max) || 100;
    const value = Number(input.value);
    const pct = max > min ? ((value - min) / (max - min)) * 100 : 0;
    input.style.setProperty('--range-progress', pct.toFixed(2) + '%');
  }

  function syncSliders() {
    const length = getLength();
    const words = getWordCount();

    if (lengthInput) {
      updateRangeFill(lengthInput);
      lengthInput.setAttribute('aria-valuetext', length + ' characters');
      if (lengthValue) lengthValue.textContent = String(length);
      if (lengthHint) {
        if (length < 12) {
          lengthHint.textContent =
            'Brief. 12 characters is the minimum we recommend; 16+ for high-value accounts.';
        } else if (length < 16) {
          lengthHint.textContent =
            'Decent. 16+ characters is the recommended minimum for high-value accounts.';
        } else {
          lengthHint.textContent =
            'Great length. At least 16 characters gives brute-force attacks serious work.';
        }
      }
    }

    if (wordsInput) {
      updateRangeFill(wordsInput);
      wordsInput.setAttribute('aria-valuetext', words + ' words');
      if (wordsValue) wordsValue.textContent = words + ' ' + (words === 1 ? 'word' : 'words');
    }
  }

  function selectedCategories() {
    return CATEGORY_DEFS.filter((def) => def.input.checked);
  }

  function syncGenerateAvailability() {
    const needsCategory = state.mode === 'random';
    const missingCategory = needsCategory && selectedCategories().length === 0;

    if (categoryError) categoryError.hidden = !missingCategory;
    ['opt-symbols', 'opt-numbers', 'opt-lowercase', 'opt-uppercase'].forEach((id) => {
      const node = document.getElementById(id);
      if (!node) return;
      const row = node.closest('.switch-row');
      if (row) row.classList.toggle('has-error', missingCategory);
    });

    const blocked = !cryptoAvailable || missingCategory || (state.mode === 'passphrase' && WORD_COUNT === 0);
    if (generateBtn) generateBtn.disabled = blocked;

    if (WORD_COUNT === 0 && state.mode === 'passphrase') {
      PG.toast('The word list failed to load. Passphrase generation is unavailable.', 'error', 'Word list missing');
    }
  }

  function updateRecommendation() {
    if (!recommendation || !recommendationText) return;

    if (!cryptoAvailable) {
      recommendation.classList.add('is-warn');
      recommendationText.textContent =
        'Secure randomness is unavailable in this browser, so generation is disabled.';
      return;
    }

    if (state.mode === 'random') {
      const settings = readRandomSettings();
      if (!settings.categories.length) {
        recommendation.classList.add('is-warn');
        recommendationText.textContent =
          'Select at least one character category to generate a password.';
        return;
      }

      const bits = formatBits(settings.entropyBits);
      if (settings.length < 12) {
        recommendation.classList.add('is-warn');
        recommendationText.textContent =
          settings.length +
          ' characters is on the short side (≈ ' +
          bits +
          ' bits). 16+ characters is recommended for high-value accounts.';
      } else {
        recommendation.classList.remove('is-warn');
        const categoryPhrase =
          settings.categories.length === 1
            ? 'the selected category'
            : 'each of the ' + settings.categories.length + ' selected categories';
        recommendationText.textContent =
          settings.length +
          ' characters · ≈ ' +
          bits +
          ' bits. At least one character from ' +
          categoryPhrase +
          ' is guaranteed.';
      }
      return;
    }

    const settings = readPassphraseSettings();
    if (WORD_COUNT === 0) {
      recommendation.classList.add('is-warn');
      recommendationText.textContent = 'The passphrase word list did not load.';
      return;
    }

    const bits = formatBits(settings.entropyBits);
    if (settings.wordCount < 6) {
      recommendation.classList.add('is-warn');
      recommendationText.textContent =
        settings.wordCount +
        ' words is on the short side (≈ ' +
        bits +
        ' bits). 6–8 words are recommended for high-value accounts.';
    } else {
      recommendation.classList.remove('is-warn');
      const extras = [];
      if (settings.appendNumber) extras.push('a two-digit number');
      if (settings.appendSymbol) extras.push('a random symbol');
      recommendationText.textContent =
        settings.wordCount +
        ' random words' +
        (extras.length ? ' + ' + extras.join(' and ') : '') +
        ' · ≈ ' +
        bits +
        ' bits. Each word is drawn uniformly from a ' +
        WORD_COUNT +
        '-word pool.';
    }
  }

  /* ------------------------------------------------------------------ *
   * Input change handling
   * ------------------------------------------------------------------ */
  function refreshSettings(options) {
    const config = Object.assign({ regenerate: true }, options || {});
    syncSliders();
    syncGenerateAvailability();
    updateRecommendation();

    if (config.regenerate && state.hasGenerated && cryptoAvailable) {
      if (!generateBtn.disabled) {
        generateSecret();
      } else if (state.mode === 'random') {
        // No categories are selected, so the previously generated value no
        // longer matches the settings. Drop it instead of leaving a stale
        // secret that could still be copied, analyzed, or saved.
        state.secret = '';
        state.entropyBits = 0;
        renderIdle();
      }
    }
  }

  /* ------------------------------------------------------------------ *
   * Tabs
   * ------------------------------------------------------------------ */
  function activateTab(mode, options) {
    const config = Object.assign({ focus: false }, options || {});
    if (mode !== 'random' && mode !== 'passphrase') return;

    const changed = state.mode !== mode;
    state.mode = mode;

    const tabs = [
      { mode: 'random', tab: tabRandom, panel: panelRandom },
      { mode: 'passphrase', tab: tabPassphrase, panel: panelPassphrase }
    ];

    for (const entry of tabs) {
      if (!entry.tab || !entry.panel) continue;
      const active = entry.mode === mode;
      entry.tab.classList.toggle('is-active', active);
      entry.tab.setAttribute('aria-selected', active ? 'true' : 'false');
      entry.tab.setAttribute('tabindex', active ? '0' : '-1');
      entry.panel.hidden = !active;
    }

    setText(tabHint, TAB_HINTS[mode]);

    if (changed) {
      refreshSettings({ regenerate: state.hasGenerated });
    } else {
      refreshSettings({ regenerate: false });
    }

    if (config.focus) {
      const target = mode === 'random' ? tabRandom : tabPassphrase;
      if (target) target.focus();
    }
  }

  function handleTabKeys(event, currentMode) {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();

    const modes = ['random', 'passphrase'];
    let index = modes.indexOf(currentMode);
    if (event.key === 'ArrowRight') index = (index + 1) % modes.length;
    else if (event.key === 'ArrowLeft') index = (index - 1 + modes.length) % modes.length;
    else if (event.key === 'Home') index = 0;
    else index = modes.length - 1;

    activateTab(modes[index], { focus: true });
  }

  if (tabRandom) {
    tabRandom.addEventListener('click', () => activateTab('random'));
    tabRandom.addEventListener('keydown', (event) => handleTabKeys(event, 'random'));
  }
  if (tabPassphrase) {
    tabPassphrase.addEventListener('click', () => activateTab('passphrase'));
    tabPassphrase.addEventListener('keydown', (event) => handleTabKeys(event, 'passphrase'));
  }

  /* ------------------------------------------------------------------ *
   * Settings listeners
   * ------------------------------------------------------------------ */
  if (lengthInput) {
    lengthInput.addEventListener('input', () => refreshSettings());
  }
  if (wordsInput) {
    wordsInput.addEventListener('input', () => refreshSettings());
  }

  for (const radio of separatorRadios) {
    radio.addEventListener('change', () => refreshSettings());
  }

  const toggleInputs = [
    upperInput,
    lowerInput,
    numberInput,
    symbolInput,
    excludeAmbiguousInput,
    capitalizeInput,
    appendNumberInput,
    appendSymbolInput
  ].filter(Boolean);

  for (const input of toggleInputs) {
    input.addEventListener('change', () => refreshSettings());
  }

  /* ------------------------------------------------------------------ *
   * Actions
   * ------------------------------------------------------------------ */
  generateBtn.addEventListener('click', () => {
    if (generateBtn.disabled) return;
    generateSecret();
  });

  function selectGeneratedText() {
    try {
      const range = document.createRange();
      range.selectNodeContents(generatedValue);
      const selection = window.getSelection();
      if (!selection) return;
      selection.removeAllRanges();
      selection.addRange(range);
    } catch (error) {
      // Best-effort UX fallback only.
    }
  }

  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      if (!state.secret) return;

      const copied = await PG.copyText(state.secret);
      if (!copied) {
        PG.toast(
          'Automatic copy was blocked. The generated value has been selected — press Ctrl/Cmd+C.',
          'error',
          'Copy failed'
        );
        selectGeneratedText();
        return;
      }

      resetCopyState();
      copyBtn.classList.add('is-success');
      const use = copyBtn.querySelector('use');
      if (use) use.setAttribute('href', '#i-check');
      setText(copyBtnLabel, 'Copied!');

      PG.toast(
        'Copied to your clipboard. Paste it directly into a password manager.',
        'success',
        'Copied'
      );

      state.copyTimer = window.setTimeout(() => {
        resetCopyState();
      }, 2000);
    });
  }

  if (saveVaultBtn) {
    saveVaultBtn.addEventListener('click', () => {
      if (!state.secret) return;
      if (!PG.vault || typeof PG.vault.requestSave !== 'function') {
        PG.toast(
          'The encrypted vault is not available on this page.',
          'error',
          'Vault unavailable'
        );
        return;
      }
      state.vaultRequestId = PG.vault.requestSave(state.secret, { source: 'generator' });
    });
  }

  document.addEventListener('pg:vault-entry-saved', (event) => {
    const detail = event.detail || {};
    if (!detail.requestId || detail.requestId !== state.vaultRequestId) return;
    state.vaultRequestId = null;
    state.vaultSaved = true;
    updateVaultButton();
  });

  document.addEventListener('pg:view-changed', (event) => {
    if (!event.detail || event.detail.route !== 'generator') return;
    if (!state.vaultRequestId) return;
    // Returned from the vault without completing the pending save.
    state.vaultRequestId = null;
    updateVaultButton();
  });

  if (analyzeBtn) {
    analyzeBtn.addEventListener('click', () => {
      if (!state.secret) return;
      if (!PG.analyzer || typeof PG.analyzer.setPassword !== 'function') {
        PG.toast('The analyzer is not available on this page.', 'error', 'Analyzer unavailable');
        return;
      }
      PG.analyzer.setPassword(state.secret, { scroll: true, focus: true });
      PG.toast(
        'Loaded into the analyzer. Local checks and the breach lookup run automatically.',
        'info',
        'Analyzing generated secret'
      );
    });
  }

  /* ------------------------------------------------------------------ *
   * Initial paint
   * ------------------------------------------------------------------ */
  if (!cryptoAvailable) {
    generateBtn.disabled = true;
    generateBtn.title = 'crypto.getRandomValues is unavailable in this browser';
  }
  // Make sure the initial mode markup matches state even if the page was
  // restored from the back-forward cache.
  const initialMode = tabPassphrase && tabPassphrase.classList.contains('is-active') ? 'passphrase' : 'random';
  state.mode = initialMode;
  renderIdle();
  activateTab(initialMode, { focus: false });
})();
