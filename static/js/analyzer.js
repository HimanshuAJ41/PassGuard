/*
 * PassGuard analyzer UI
 * ---------------------
 * Wires the real-time analysis engine, breach lookup, browser-local audit
 * logging, and the encrypted vault save action to the DOM. The password is
 * held only in this closure and in the input element. It is never logged,
 * sent to the server, or written to unencrypted storage.
 */
(function () {
  'use strict';

  const PG = window.PassGuard;
  if (!PG) return;

  const input = PG.$('#password-input');
  if (!input) return;

  const elements = {
    charCount: PG.$('#char-count'),
    toggleVisibility: PG.$('#toggle-visibility'),
    visibilityIcon: PG.$('#visibility-icon'),
    clear: PG.$('#clear-password'),
    strengthBlock: PG.$('#strength-block'),
    strengthLabel: PG.$('#strength-label'),
    strengthScore: PG.$('#strength-score'),
    strengthTrack: PG.$('#strength-track'),
    strengthFill: PG.$('#strength-fill'),
    entropy: PG.$('#entropy-value'),
    entropySub: PG.$('#entropy-sub'),
    crackTime: PG.$('#cracktime-value'),
    crackTimeSub: PG.$('#cracktime-sub'),
    length: PG.$('#length-value'),
    lengthSub: PG.$('#length-sub'),
    checklist: PG.$('#checklist'),
    checklistCount: PG.$('#checklist-count'),
    patternAlerts: PG.$('#pattern-alerts'),
    patternCount: PG.$('#pattern-count'),
    pool: PG.$('#pool-value'),
    unique: PG.$('#unique-value'),
    classes: PG.$('#classes-value'),
    passphrase: PG.$('#passphrase-value'),
    snapshotChip: PG.$('#snapshot-chip'),
    insightTip: PG.$('#insight-tip-text'),
    saveButton: PG.$('#save-audit-btn'),
    saveVaultButton: PG.$('#save-vault-btn'),
    breachPanel: PG.$('#breach-panel'),
    breachTitle: PG.$('#breach-title'),
    breachMessage: PG.$('#breach-message'),
    breachIconUse: PG.$('#breach-icon-use'),
    breachCountWrap: PG.$('#breach-count-wrap'),
    breachCount: PG.$('#breach-count'),
    breachRetry: PG.$('#breach-retry'),
    samples: PG.$$('[data-example]')
  };

  const state = {
    password: '',
    source: 'manual',
    analysis: null,
    breach: { status: 'not_checked', count: 0 },
    breachToken: 0,
    savedSignature: null,
    vaultSavedSignature: null,
    vaultRequestId: null
  };

  const scheduleBreachCheck = makeDebouncer(() => {
    if (!state.password.trim()) return;
    runBreachCheck(state.password);
  }, 800);

  function makeDebouncer(fn, wait) {
    let timer = null;
    const debounced = function debounced() {
      clearTimeout(timer);
      timer = setTimeout(fn, wait);
    };
    debounced.cancel = () => clearTimeout(timer);
    return debounced;
  }

  /* ------------------------------------------------------------------ *
   * Rendering helpers
   * ------------------------------------------------------------------ */
  function setText(node, value) {
    if (node) node.textContent = value;
  }

  function setButtonContent(button, iconName, label) {
    if (!button) return;
    button.replaceChildren();
    button.appendChild(PG.createIcon(iconName, 'icon'));
    const span = document.createElement('span');
    span.textContent = label;
    button.appendChild(span);
  }

  function formatCount(value) {
    return Number(value || 0).toLocaleString('en-US');
  }

  function currentSignature(analysis) {
    const source = analysis || state.analysis;
    if (!source) return '';
    return [
      source.length,
      source.score,
      source.entropy,
      state.breach.status,
      state.breach.count || 0
    ].join(':');
  }

  function renderEmpty() {
    state.analysis = null;
    if (elements.strengthBlock) elements.strengthBlock.dataset.rating = 'empty';
    setText(elements.strengthLabel, 'Awaiting input');
    setText(elements.strengthScore, '0');
    if (elements.strengthFill) elements.strengthFill.style.width = '0%';
    if (elements.strengthTrack) {
      elements.strengthTrack.setAttribute('aria-valuenow', '0');
      elements.strengthTrack.setAttribute('aria-valuetext', 'No password entered');
    }
    setText(elements.entropy, '—');
    setText(elements.entropySub, 'bits');
    setText(elements.crackTime, '—');
    setText(elements.crackTimeSub, '100B guesses/sec');
    setText(elements.length, '0');
    setText(elements.lengthSub, 'characters');
    setText(elements.pool, '—');
    setText(elements.unique, '—');
    setText(elements.classes, '—');
    setText(elements.passphrase, '—');
    setText(elements.snapshotChip, 'Idle');
    setText(
      elements.insightTip,
      'Tip: length beats complexity. A 16-character passphrase is often stronger — and easier to remember — than a short jumble of symbols.'
    );
    setText(elements.checklistCount, '0 / 0');

    if (elements.checklist) {
      const note = document.createElement('li');
      note.className = 'empty-note';
      note.textContent = 'Enter a password to see targeted recommendations.';
      elements.checklist.replaceChildren(note);
    }

    if (elements.patternAlerts) {
      const note = document.createElement('li');
      note.className = 'empty-note';
      note.textContent = 'No weak patterns detected yet.';
      elements.patternAlerts.replaceChildren(note);
    }
    if (elements.patternCount) {
      elements.patternCount.className = 'chip chip-muted';
      elements.patternCount.textContent = 'None';
    }
  }

  function renderChecklist(analysis) {
    if (!elements.checklist) return;
    const fragment = document.createDocumentFragment();
    const symbols = { pass: '✓', warn: '!', fail: '×', pending: '…' };

    for (const item of analysis.checklist) {
      const row = document.createElement('li');
      row.className = 'check-item is-' + item.status;

      const icon = document.createElement('span');
      icon.className = 'check-icon';
      icon.setAttribute('aria-hidden', 'true');
      icon.textContent = symbols[item.status] || '…';

      const copy = document.createElement('div');
      copy.className = 'check-copy';
      const title = document.createElement('strong');
      title.textContent = item.title;
      const detail = document.createElement('span');
      detail.textContent = item.detail;
      copy.appendChild(title);
      copy.appendChild(detail);

      row.appendChild(icon);
      row.appendChild(copy);
      fragment.appendChild(row);
    }

    elements.checklist.replaceChildren(fragment);
    setText(
      elements.checklistCount,
      analysis.passedChecks + ' / ' + analysis.totalChecks
    );
  }

  function renderWarnings(analysis) {
    if (!elements.patternAlerts) return;
    const fragment = document.createDocumentFragment();

    for (const warning of analysis.warnings) {
      const row = document.createElement('li');
      row.className = 'pattern-item severity-' + (warning.severity || 'info');
      const title = document.createElement('strong');
      title.textContent = warning.title;
      const detail = document.createElement('span');
      detail.textContent = warning.detail;
      row.appendChild(title);
      row.appendChild(detail);
      fragment.appendChild(row);
    }

    elements.patternAlerts.replaceChildren(fragment);

    const alertCount = analysis.warnings.filter(
      (warning) => warning.severity === 'high' || warning.severity === 'medium'
    ).length;
    if (elements.patternCount) {
      elements.patternCount.className = 'chip ' + (alertCount ? 'chip-weak' : 'chip-muted');
      elements.patternCount.textContent = alertCount
        ? alertCount + ' alert' + (alertCount === 1 ? '' : 's')
        : 'Clear';
    }
  }

  function renderBreach() {
    if (!elements.breachPanel) return;
    const status = state.breach.status || 'not_checked';
    const stateName =
      status === 'not_checked'
        ? 'idle'
        : status === 'checking'
          ? 'checking'
          : status === 'clean'
            ? 'clean'
            : status === 'pwned'
              ? 'pwned'
              : status === 'unavailable'
                ? 'unavailable'
                : 'error';

    elements.breachPanel.dataset.state = stateName;
    elements.breachCountWrap.hidden = status !== 'pwned';
    elements.breachRetry.hidden = status === 'not_checked' || status === 'checking';

    if (status === 'checking') {
      setText(elements.breachTitle, 'Checking breach databases…');
      setText(
        elements.breachMessage,
        'Only a 5-character hash prefix leaves this device. Your password stays here.'
      );
      if (elements.breachIconUse) elements.breachIconUse.setAttribute('href', '#i-shield');
      return;
    }

    if (status === 'clean') {
      setText(elements.breachTitle, 'No breach exposure found');
      setText(
        elements.breachMessage,
        'This password was not found in the Pwned Passwords corpus. Keep it unique and store it in a password manager.'
      );
      if (elements.breachIconUse) elements.breachIconUse.setAttribute('href', '#i-shield-check');
      return;
    }

    if (status === 'pwned') {
      const count = Number(state.breach.count || 0);
      setText(elements.breachTitle, 'Exposed in a data breach');
      setText(
        elements.breachMessage,
        'This password appears in known breach data. Attackers can try it immediately — replace it everywhere it was used.'
      );
      setText(elements.breachCount, formatCount(count));
      if (elements.breachIconUse) elements.breachIconUse.setAttribute('href', '#i-alert');
      return;
    }

    if (status === 'error' || status === 'unavailable') {
      setText(elements.breachTitle, 'Breach check unavailable');
      setText(
        elements.breachMessage,
        (state.breach.message ||
          'The breach service could not be reached.') +
          ' Local analysis is unaffected. Try again shortly.'
      );
      if (elements.breachIconUse) elements.breachIconUse.setAttribute('href', '#i-info');
      return;
    }

    if (status === 'unknown') {
      setText(elements.breachTitle, 'Breach status unknown');
      setText(elements.breachMessage, 'The check did not complete. Try again when you are ready.');
      if (elements.breachIconUse) elements.breachIconUse.setAttribute('href', '#i-info');
      return;
    }

    // not_checked
    if (state.password.length > 0 && state.password.trim().length === 0) {
      setText(elements.breachTitle, 'Nothing to check');
      setText(
        elements.breachMessage,
        'Whitespace-only input is not sent to the breach service. Enter a real password.'
      );
    } else {
      setText(elements.breachTitle, 'Not checked yet');
      setText(
        elements.breachMessage,
        'Type a password to check it against known breach corpora.'
      );
    }
    if (elements.breachIconUse) elements.breachIconUse.setAttribute('href', '#i-shield');
  }

  function renderAnalysis() {
    const analysis = PG.core.analyzePassword(state.password, { breach: state.breach });
    state.analysis = analysis;

    if (elements.strengthBlock) elements.strengthBlock.dataset.rating = analysis.rating.slug;
    setText(elements.strengthLabel, analysis.rating.label);
    setText(elements.strengthScore, String(analysis.score));
    if (elements.strengthFill) elements.strengthFill.style.width = analysis.score + '%';
    if (elements.strengthTrack) {
      elements.strengthTrack.setAttribute('aria-valuenow', String(analysis.score));
      elements.strengthTrack.setAttribute(
        'aria-valuetext',
        analysis.rating.label + ', ' + analysis.score + ' out of 100'
      );
    }

    setText(elements.entropy, analysis.entropy.toFixed(1));
    setText(elements.entropySub, 'bits');
    setText(elements.crackTime, analysis.crackTime.label);
    setText(elements.crackTimeSub, '100B guesses/sec');
    setText(elements.length, String(analysis.length));
    setText(elements.lengthSub, 'characters · ' + analysis.lengthTier);
    setText(elements.pool, analysis.poolSize ? String(analysis.poolSize) + ' chars' : '—');
    setText(elements.unique, String(analysis.uniqueChars));
    setText(
      elements.classes,
      analysis.classes.classCount + ' of 4' + (analysis.classes.hasUnicode ? ' + Unicode' : '')
    );
    setText(
      elements.passphrase,
      analysis.passphrase ? analysis.passphrase.tokenCount + ' tokens' : 'No'
    );
    setText(
      elements.snapshotChip,
      state.breach.status === 'pwned' ? 'Breached' : analysis.rating.label
    );
    setText(elements.insightTip, analysis.tip);

    renderChecklist(analysis);
    renderWarnings(analysis);
  }

  function render() {
    renderBreach();
    if (state.password.length === 0) {
      renderEmpty();
    } else {
      renderAnalysis();
    }
    updateSaveButtons();
  }

  function updateAuditButton(valid, signature, saved, checking) {
    const button = elements.saveButton;
    if (!button) return;

    button.disabled = !valid || checking || saved;
    button.classList.toggle('is-success', saved);

    if (saved) {
      setButtonContent(button, 'check', 'Logged locally');
    } else {
      setButtonContent(button, 'database', 'Log audit locally');
    }
  }

  function updateVaultButton(valid, signature, saved, checking) {
    const button = elements.saveVaultButton;
    if (!button) return;

    const vaultSaved = Boolean(signature && state.vaultSavedSignature === signature);
    button.disabled = !valid || checking || vaultSaved;
    button.classList.toggle('is-success', vaultSaved);

    if (vaultSaved) {
      setButtonContent(button, 'check', 'Saved to vault');
    } else {
      setButtonContent(button, 'lock', 'Save to vault');
    }
  }

  function updateSaveButtons() {
    const analysis = state.analysis;
    const valid = Boolean(analysis && analysis.valid && analysis.length > 0);
    const checking = state.breach.status === 'checking';
    const signature = valid ? currentSignature(analysis) : '';
    const saved = Boolean(signature && state.savedSignature === signature);

    updateAuditButton(valid, signature, saved, checking);
    updateVaultButton(valid, signature, saved, checking);
  }

  function updateCharCount() {
    const count = Array.from(input.value).length;
    setText(elements.charCount, count + ' character' + (count === 1 ? '' : 's'));
  }

  /* ------------------------------------------------------------------ *
   * Breach lookup
   * ------------------------------------------------------------------ */
  async function runBreachCheck(password) {
    if (!password || !password.trim()) return;
    if (!PG.hibp) {
      state.breach = {
        status: 'unavailable',
        count: 0,
        message: 'The breach module did not load.'
      };
      render();
      return;
    }

    const token = ++state.breachToken;
    state.breach = { status: 'checking', count: 0 };
    renderBreach();
    updateSaveButtons();

    try {
      const result = await PG.hibp.checkPassword(password);
      if (token !== state.breachToken || password !== state.password) return;
      state.breach = result;
    } catch (error) {
      if (token !== state.breachToken) return;
      state.breach = {
        status: error.status === 429 ? 'unavailable' : 'error',
        count: 0,
        message: error.message || 'The breach service could not be reached.'
      };
    }

    render();
  }

  /* ------------------------------------------------------------------ *
   * Input handlers
   * ------------------------------------------------------------------ */
  function handleInput(source) {
    state.password = input.value;
    // Only the generator handoff tags an audit as "generator"; any later
    // manual edit, sample click, or clear drops back to "manual".
    state.source = source === 'generator' ? 'generator' : 'manual';
    state.breachToken += 1;
    state.savedSignature = null;
    state.vaultSavedSignature = null;
    state.vaultRequestId = null;
    state.breach = { status: 'not_checked', count: 0 };

    updateCharCount();
    render();

    if (state.password.trim().length === 0) {
      scheduleBreachCheck.cancel();
      return;
    }
    scheduleBreachCheck();
  }

  input.addEventListener('input', () => handleInput('manual'));

  if (elements.toggleVisibility) {
    elements.toggleVisibility.addEventListener('click', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      elements.toggleVisibility.setAttribute('aria-pressed', show ? 'true' : 'false');
      elements.toggleVisibility.setAttribute(
        'aria-label',
        show ? 'Hide password' : 'Show password'
      );
      elements.toggleVisibility.title = show ? 'Hide password' : 'Show password';
      if (elements.visibilityIcon) {
        elements.visibilityIcon.setAttribute('href', show ? '#i-eye-off' : '#i-eye');
      }
      input.focus({ preventScroll: true });
    });
  }

  if (elements.clear) {
    elements.clear.addEventListener('click', () => {
      input.value = '';
      handleInput('manual');
      input.focus();
    });
  }

  for (const sample of elements.samples) {
    sample.addEventListener('click', () => {
      input.value = sample.getAttribute('data-example') || '';
      handleInput('manual');
      input.focus({ preventScroll: true });
    });
  }

  if (elements.breachRetry) {
    elements.breachRetry.addEventListener('click', () => {
      if (!state.password.trim()) {
        PG.toast('Enter a password first.', 'warning', 'Nothing to check');
        input.focus();
        return;
      }
      scheduleBreachCheck.cancel();
      runBreachCheck(state.password);
    });
  }

  /* ------------------------------------------------------------------ *
   * Browser-local audit logging and encrypted vault handoff
   * ------------------------------------------------------------------ */
  if (elements.saveButton) {
    elements.saveButton.addEventListener('click', () => {
      const analysis = state.analysis;
      if (!analysis || !analysis.valid) return;
      const signature = currentSignature(analysis);
      if (state.savedSignature === signature) return;

      const breachStatus = ['clean', 'pwned', 'unknown'].includes(state.breach.status)
        ? state.breach.status
        : 'not_checked';
      const breachCount = breachStatus === 'pwned' ? state.breach.count : 0;

      try {
        if (!PG.activity || typeof PG.activity.record !== 'function') {
          throw new Error('Local activity storage is unavailable in this browser.');
        }
        const saved = PG.activity.record({
          score: analysis.score,
          entropy: analysis.entropy,
          length: analysis.length,
          breach_status: breachStatus,
          breach_count: breachCount,
          source: state.source
        });
        state.savedSignature = signature;
        updateSaveButtons();
        PG.toast(
          'Rating: ' + saved.rating + ' · Entropy: ' + analysis.entropy.toFixed(1) +
            ' bits. Metadata only — kept in this browser, never on a server.',
          'success',
          'Audit logged locally'
        );
      } catch (error) {
        updateSaveButtons();
        PG.toast(
          error.message || 'Could not log the audit in this browser.',
          'error',
          'Log failed'
        );
      }
    });
  }

  if (elements.saveVaultButton) {
    elements.saveVaultButton.addEventListener('click', () => {
      const analysis = state.analysis;
      if (!analysis || !analysis.valid || !state.password) return;
      if (!PG.vault || typeof PG.vault.requestSave !== 'function') {
        PG.toast(
          'The encrypted vault is not available on this page.',
          'error',
          'Vault unavailable'
        );
        return;
      }
      state.vaultRequestId = PG.vault.requestSave(state.password, { source: state.source });
    });
  }

  document.addEventListener('pg:vault-entry-saved', (event) => {
    const detail = event.detail || {};
    if (!detail.requestId || detail.requestId !== state.vaultRequestId) return;
    state.vaultRequestId = null;
    if (state.analysis) state.vaultSavedSignature = currentSignature(state.analysis);
    updateSaveButtons();
  });

  document.addEventListener('pg:view-changed', (event) => {
    if (!event.detail || event.detail.route !== 'analyzer') return;
    if (!state.vaultRequestId) return;
    // Returned from the vault without completing the pending save.
    state.vaultRequestId = null;
    updateSaveButtons();
  });

  /* ------------------------------------------------------------------ *
   * Public bridge for the generator's "Analyze this password" action
   * ------------------------------------------------------------------ */
  PG.analyzer = {
    setPassword(value, options) {
      const config = Object.assign({ scroll: true, focus: true }, options || {});
      input.value = String(value || '');
      handleInput('generator');

      const position = () => {
        if (config.scroll) {
          const section = document.getElementById('analyzer');
          if (section) section.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        if (config.focus) {
          window.setTimeout(() => input.focus({ preventScroll: true }), 420);
        }
      };

      const view = document.getElementById('view-analyzer');
      const active = Boolean(view && !view.hidden);
      if (active) {
        window.requestAnimationFrame(position);
        return;
      }

      const waitForAnalyzer = (event) => {
        if (!event.detail || event.detail.route !== 'analyzer') return;
        document.removeEventListener('pg:view-changed', waitForAnalyzer);
        window.requestAnimationFrame(position);
      };
      document.addEventListener('pg:view-changed', waitForAnalyzer);

      if (PG.router && typeof PG.router.navigate === 'function') {
        PG.router.navigate('analyzer');
      } else {
        window.location.hash = '#/analyzer';
      }
    },
    focus() {
      input.focus();
    }
  };

  /* Initial paint */
  updateCharCount();
  render();
})();
