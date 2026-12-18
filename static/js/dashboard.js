/*
 * PassGuard local activity dashboard controller
 * --------------------------------------------
 * Hydrates the KPIs, charts, and recent metadata-only audit table entirely
 * from this browser's localStorage via PG.activity, draws dependency-free
 * canvas charts, and handles CSV export and clearing the local log.
 *
 * There is no server API and no database. The data handled here contains no
 * passwords or hashes - only coarse audit metadata.
 */
(function () {
  'use strict';

  const PG = window.PassGuard;
  if (!PG || !PG.activity) return;

  const $ = PG.$;
  const ratingCanvas = $('#rating-chart');
  const activityCanvas = $('#activity-chart');
  const auditsBody = $('#audits-body');
  if (!ratingCanvas && !activityCanvas && !auditsBody) return;

  /* ------------------------------------------------------------------ *
   * Elements
   * ------------------------------------------------------------------ */
  const els = {
    refreshDashboard: $('#refresh-dashboard'),
    refreshTable: $('#refresh-table'),
    exportAudits: $('#export-audits'),
    exportAuditsFoot: $('#export-audits-foot'),
    clearLogBtn: $('#clear-log-btn'),
    auditTable: $('.audit-table'),

    statTotal: $('#stat-total'),
    statTotalSub: $('#stat-total-sub'),
    statEntropy: $('#stat-entropy'),
    statAvgScore: $('#stat-avg-score'),
    entropyMeterFill: $('#entropy-meter-fill'),
    statWeakPct: $('#stat-weak-pct'),
    statWeakCount: $('#stat-weak-count'),
    statStrongPct: $('#stat-strong-pct'),
    weakBarWeak: $('#weak-bar-weak'),
    weakBarFair: $('#weak-bar-fair'),
    weakBarStrong: $('#weak-bar-strong'),
    statBreached: $('#stat-breached'),
    statBreachPct: $('#stat-breach-pct'),

    donutTotal: $('#donut-total'),
    legendWeak: $('#legend-weak'),
    legendWeakCount: $('#legend-weak-count'),
    legendFair: $('#legend-fair'),
    legendFairCount: $('#legend-fair-count'),
    legendStrong: $('#legend-strong'),
    legendStrongCount: $('#legend-strong-count'),
    footStrong: $('#foot-strong'),
    footWeak: $('#foot-weak'),

    activityRange: $('#activity-range'),
    activityPeak: $('#activity-peak'),
    activityTotal: $('#activity-total'),

    tableCount: $('#table-count'),
    tableCountUnit: $('#table-count-unit'),
    auditsBody: auditsBody,
    ratingChart: ratingCanvas,
    activityChart: activityCanvas
  };

  /* ------------------------------------------------------------------ *
   * Constants sharing the stylesheet's visual language
   * ------------------------------------------------------------------ */
  const FONT_SANS =
    '"Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, "Helvetica Neue", Arial, sans-serif';
  const FONT_MONO =
    '"Cascadia Code", "JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace';
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  const RATING_SLUGS = {
    'Very Weak': 'very-weak',
    Weak: 'weak',
    Fair: 'fair',
    Strong: 'strong',
    'Very Strong': 'very-strong'
  };

  const SOURCE_LABELS = {
    manual: 'Manual',
    generator: 'Generator',
    import: 'Import'
  };

  const state = {
    stats: null,
    audits: [],
    records: [],
    donutFrame: 0,
    activityFrame: 0
  };

  /* ------------------------------------------------------------------ *
   * Small helpers
   * ------------------------------------------------------------------ */
  function setText(node, text) {
    if (node) node.textContent = text;
  }

  function setTableCount(total) {
    setText(els.tableCount, formatInt(total));
    setText(els.tableCountUnit, numeric(total) === 1 ? 'record' : 'records');
  }

  function numeric(value, fallback) {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
    return typeof fallback === 'number' ? fallback : 0;
  }

  function clamp(value, low, high) {
    return Math.min(high, Math.max(low, value));
  }

  function formatInt(value) {
    return PG.formatNumber(numeric(value), 0);
  }

  function formatPct(value) {
    return clamp(numeric(value), 0, 100).toFixed(1);
  }

  function setWidth(node, value) {
    if (!node) return;
    node.style.width = clamp(numeric(value), 0, 100).toFixed(1) + '%';
  }

  function prefersReducedMotion() {
    return Boolean(
      window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  }

  function easeOutCubic(t) {
    return 1 - Math.pow(1 - t, 3);
  }

  function createIcon(name, className) {
    return PG.createIcon(name, className || 'icon');
  }

  function formatDayNumber(isoDate) {
    const text = String(isoDate || '');
    const day = Number.parseInt(text.slice(8, 10), 10);
    return Number.isFinite(day) ? String(day) : text;
  }

  function formatDayLabel(isoDate) {
    const parts = String(isoDate || '').split('-');
    const month = Number.parseInt(parts[1], 10);
    const day = Number.parseInt(parts[2], 10);
    if (!Number.isFinite(month) || !Number.isFinite(day) || month < 1 || month > 12) {
      return String(isoDate || '');
    }
    return MONTHS[month - 1] + ' ' + day;
  }

  /* ------------------------------------------------------------------ *
   * Canvas setup
   * ------------------------------------------------------------------ */
  function prepareCanvas(canvas) {
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    if (!rect || rect.width < 2 || rect.height < 2) return null;

    const dpr = Math.min(window.devicePixelRatio || 1, 3);
    const width = Math.round(rect.width);
    const height = Math.round(rect.height);
    const pixelWidth = Math.max(1, Math.round(width * dpr));
    const pixelHeight = Math.max(1, Math.round(height * dpr));

    if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
      canvas.width = pixelWidth;
      canvas.height = pixelHeight;
    }

    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    return { ctx: ctx, width: width, height: height };
  }

  function roundedTopRect(ctx, x, y, width, height, radius) {
    const r = clamp(radius, 0, Math.min(width / 2, height));
    ctx.beginPath();
    ctx.moveTo(x, y + height);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.lineTo(x + width - r, y);
    ctx.quadraticCurveTo(x + width, y, x + width, y + r);
    ctx.lineTo(x + width, y + height);
    ctx.closePath();
  }

  /* ------------------------------------------------------------------ *
   * Doughnut chart: weak / fair / strong distribution
   * ------------------------------------------------------------------ */
  function drawDonut(stats, animate) {
    const canvas = els.ratingChart;
    if (!canvas) return;

    const prep = prepareCanvas(canvas);
    if (!prep) return;

    const ctx = prep.ctx;
    const width = prep.width;
    const height = prep.height;

    if (state.donutFrame) {
      cancelAnimationFrame(state.donutFrame);
      state.donutFrame = 0;
    }

    const total = Math.max(0, numeric(stats.total));
    const segments = [
      { value: Math.max(0, numeric(stats.weak)), color: '#fb7185', glow: 'rgba(251, 113, 133, 0.5)' },
      { value: Math.max(0, numeric(stats.fair)), color: '#fbbf24', glow: 'rgba(251, 191, 36, 0.42)' },
      { value: Math.max(0, numeric(stats.strong)), color: '#34d399', glow: 'rgba(52, 211, 153, 0.5)' }
    ];

    canvas.setAttribute(
      'aria-label',
      'Doughnut chart: ' +
        formatInt(segments[0].value) +
        ' weak, ' +
        formatInt(segments[1].value) +
        ' fair, and ' +
        formatInt(segments[2].value) +
        ' strong passwords across ' +
        formatInt(total) +
        (total === 1 ? ' audit.' : ' audits.')
    );

    const cx = width / 2;
    const cy = height / 2;
    const size = Math.min(width, height);
    const outer = size / 2 - 5;
    const thickness = clamp(size * 0.13, 14, 28);
    const radius = outer - thickness / 2;
    const startAngle = -Math.PI / 2;
    const nonzero = segments.filter((segment) => segment.value > 0).length;
    const gap = nonzero > 1 ? 0.055 : 0;
    const shouldAnimate = Boolean(animate) && !prefersReducedMotion() && total > 0;

    function paint(progress) {
      ctx.clearRect(0, 0, width, height);

      // Base track
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(151, 182, 215, 0.085)';
      ctx.lineWidth = thickness;
      ctx.lineCap = 'butt';
      ctx.stroke();

      // Subtle inner accent ring
      ctx.beginPath();
      ctx.arc(cx, cy, Math.max(1, radius - thickness / 2 - 4), 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(151, 182, 215, 0.06)';
      ctx.lineWidth = 1;
      ctx.stroke();

      if (total <= 0) return;

      const sweep = Math.PI * 2 * clamp(progress, 0, 1);
      let cursor = 0;

      for (const segment of segments) {
        if (segment.value <= 0) continue;

        const segmentAngle = (segment.value / total) * Math.PI * 2;
        const remaining = sweep - cursor;
        if (remaining <= 0) break;

        const visible = Math.min(segmentAngle, remaining);
        const fullyShown = visible >= segmentAngle - 0.000001;
        const padStart = gap / 2;
        const padEnd = fullyShown ? gap / 2 : 0;
        const from = startAngle + cursor + padStart;
        const to = startAngle + cursor + visible - padEnd;

        if (to > from) {
          ctx.save();
          ctx.beginPath();
          ctx.lineWidth = thickness;
          ctx.lineCap = 'butt';
          ctx.strokeStyle = segment.color;
          ctx.shadowColor = segment.glow;
          ctx.shadowBlur = 14;
          ctx.arc(cx, cy, radius, from, to);
          ctx.stroke();
          ctx.restore();
        }

        cursor += segmentAngle;
      }
    }

    if (!shouldAnimate) {
      paint(1);
      return;
    }

    const startedAt = performance.now();
    const duration = 760;

    function frame(now) {
      const t = Math.min(1, (now - startedAt) / duration);
      paint(easeOutCubic(t));
      if (t < 1) {
        state.donutFrame = requestAnimationFrame(frame);
      } else {
        state.donutFrame = 0;
      }
    }

    paint(0);
    state.donutFrame = requestAnimationFrame(frame);
  }

  /* ------------------------------------------------------------------ *
   * Bar chart: anonymized audits over the last 14 days
   * ------------------------------------------------------------------ */
  function drawActivity(stats, animate) {
    const canvas = els.activityChart;
    if (!canvas) return;

    const prep = prepareCanvas(canvas);
    if (!prep) return;

    const ctx = prep.ctx;
    const width = prep.width;
    const height = prep.height;

    if (state.activityFrame) {
      cancelAnimationFrame(state.activityFrame);
      state.activityFrame = 0;
    }

    const daily = Array.isArray(stats.daily) ? stats.daily : [];
    const values = daily.map((item) => Math.max(0, numeric(item && item.count)));
    const total = values.reduce((sum, value) => sum + value, 0);
    const windowDays = Math.max(1, Math.round(numeric(stats.days, daily.length || 14)));

    let peakIndex = -1;
    let peakCount = 0;
    values.forEach((value, index) => {
      if (value > peakCount) {
        peakCount = value;
        peakIndex = index;
      }
    });

    setText(els.activityRange, windowDays + ' days');
    if (peakIndex >= 0) {
      setText(
        els.activityPeak,
        formatDayLabel(daily[peakIndex].date) +
          ' · ' +
          formatInt(peakCount) +
          (peakCount === 1 ? ' audit' : ' audits')
      );
    } else {
      setText(els.activityPeak, '—');
    }
    setText(els.activityTotal, formatInt(total));

    canvas.setAttribute(
      'aria-label',
      'Bar chart of local audit activity over the last ' +
        daily.length +
        ' days: ' +
        formatInt(total) +
        (total === 1 ? ' audit' : ' audits') +
        ' in the window' +
        (peakIndex >= 0
          ? ', peaking at ' +
            formatInt(peakCount) +
            (peakCount === 1 ? ' audit on ' : ' audits on ') +
            formatDayLabel(daily[peakIndex].date) +
            '.'
          : ', with no activity yet.')
    );

    const pad = { top: 18, right: 10, bottom: 28, left: 34 };
    const plotWidth = Math.max(20, width - pad.left - pad.right);
    const plotHeight = Math.max(20, height - pad.top - pad.bottom);
    const baseline = pad.top + plotHeight;

    // Keep the y-axis on four equal, integer-friendly intervals with headroom.
    const niceMax = Math.max(4, Math.ceil((Math.max(1, peakCount) * 1.15) / 4) * 4);
    const shouldAnimate = Boolean(animate) && !prefersReducedMotion();

    function paint(progress) {
      ctx.clearRect(0, 0, width, height);

      // Horizontal grid + y-axis labels
      ctx.font = '600 10px ' + FONT_MONO;
      ctx.textBaseline = 'middle';
      ctx.textAlign = 'right';

      for (let tick = 0; tick <= 4; tick += 1) {
        const y = pad.top + (plotHeight / 4) * tick;
        const tickValue = Math.round(niceMax - (niceMax / 4) * tick);

        ctx.beginPath();
        ctx.moveTo(pad.left, y + 0.5);
        ctx.lineTo(pad.left + plotWidth, y + 0.5);
        ctx.strokeStyle =
          tick === 4 ? 'rgba(151, 182, 215, 0.17)' : 'rgba(151, 182, 215, 0.075)';
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.fillStyle = '#5c7089';
        ctx.fillText(String(tickValue), pad.left - 8, y);
      }

      if (!daily.length) {
        ctx.fillStyle = '#7f93ab';
        ctx.font = '500 12px ' + FONT_SANS;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText('No activity data available yet.', pad.left + plotWidth / 2, pad.top + plotHeight / 2);
        return;
      }

      const count = daily.length;
      const slot = plotWidth / count;
      const barWidth = Math.max(5, Math.min(26, slot * 0.54));
      const radius = Math.min(5, barWidth / 2);
      const labelStep = slot < 26 ? 2 : 1;

      for (let index = 0; index < count; index += 1) {
        const value = values[index];
        const centerX = pad.left + slot * (index + 0.5);
        const barX = centerX - barWidth / 2;
        const isPeak = index === peakIndex && value > 0;

        if (value > 0) {
          const fullHeight = (value / niceMax) * plotHeight;
          const barHeight = Math.max(2, fullHeight * clamp(progress, 0, 1));
          const barY = baseline - barHeight;

          const gradient = ctx.createLinearGradient(0, barY, 0, baseline);
          if (isPeak) {
            gradient.addColorStop(0, '#a5f3fc');
            gradient.addColorStop(0.45, '#22d3ee');
            gradient.addColorStop(1, 'rgba(52, 211, 153, 0.6)');
          } else {
            gradient.addColorStop(0, 'rgba(34, 211, 238, 0.82)');
            gradient.addColorStop(1, 'rgba(34, 211, 238, 0.13)');
          }

          ctx.save();
          if (isPeak) {
            ctx.shadowColor = 'rgba(34, 211, 238, 0.5)';
            ctx.shadowBlur = 16;
          }
          ctx.fillStyle = gradient;
          roundedTopRect(ctx, barX, barY, barWidth, barHeight, Math.min(radius, barHeight));
          ctx.fill();
          ctx.restore();
        } else {
          // Tiny baseline stub keeps empty days visually anchored.
          ctx.fillStyle = 'rgba(151, 182, 215, 0.15)';
          roundedTopRect(ctx, barX, baseline - 2, barWidth, 2, 1);
          ctx.fill();
        }

        if (index % labelStep === 0 || index === count - 1) {
          ctx.font = (isPeak ? '600 ' : '500 ') + '10px ' + FONT_MONO;
          ctx.fillStyle = isPeak ? '#67e8f9' : '#5c7089';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'top';
          ctx.fillText(formatDayNumber(daily[index].date), centerX, baseline + 9);
        }
      }
    }

    if (!shouldAnimate || total === 0) {
      paint(1);
      return;
    }

    const startedAt = performance.now();
    const duration = 700;

    function frame(now) {
      const t = Math.min(1, (now - startedAt) / duration);
      paint(easeOutCubic(t));
      if (t < 1) {
        state.activityFrame = requestAnimationFrame(frame);
      } else {
        state.activityFrame = 0;
      }
    }

    paint(0);
    state.activityFrame = requestAnimationFrame(frame);
  }

  /* ------------------------------------------------------------------ *
   * KPI cards and legend
   * ------------------------------------------------------------------ */
  function renderStats(stats, animate) {
    const total = Math.max(0, numeric(stats.total));
    const avgEntropy = numeric(stats.avg_entropy);
    const avgScore = numeric(stats.avg_score);
    const weak = Math.max(0, numeric(stats.weak));
    const fair = Math.max(0, numeric(stats.fair));
    const strong = Math.max(0, numeric(stats.strong));
    const breached = Math.max(0, numeric(stats.breached));

    // KPI 1 - volume
    setText(els.statTotal, formatInt(total));
    setText(
      els.statTotalSub,
      total > 0
        ? formatInt(total) + (total === 1 ? ' record' : ' records') + ' in this browser'
        : 'Stored only in this browser'
    );

    // KPI 2 - entropy
    setText(els.statEntropy, avgEntropy.toFixed(1));
    setText(els.statAvgScore, avgScore.toFixed(1));
    setWidth(els.entropyMeterFill, avgEntropy);

    // KPI 3 - weak share
    setText(els.statWeakPct, formatPct(stats.weak_pct));
    setText(els.statWeakCount, formatInt(weak));
    setText(els.statStrongPct, formatPct(stats.strong_pct));
    setWidth(els.weakBarWeak, stats.weak_pct);
    setWidth(els.weakBarFair, stats.fair_pct);
    setWidth(els.weakBarStrong, stats.strong_pct);

    // KPI 4 - breaches
    setText(els.statBreached, formatInt(breached));
    setText(els.statBreachPct, formatPct(stats.breach_pct));

    // Donut legend + footer
    setText(els.donutTotal, formatInt(total));
    setText(els.legendWeak, formatPct(stats.weak_pct) + '%');
    setText(els.legendWeakCount, formatInt(weak));
    setText(els.legendFair, formatPct(stats.fair_pct) + '%');
    setText(els.legendFairCount, formatInt(fair));
    setText(els.legendStrong, formatPct(stats.strong_pct) + '%');
    setText(els.legendStrongCount, formatInt(strong));
    setText(els.footStrong, formatInt(strong));
    setText(els.footWeak, formatInt(weak));
    setTableCount(total);

    // Charts (skip drawing while the view is hidden; the view-changed
    // listener redraws with animation once the dashboard is on screen).
    if (isDashboardVisible()) {
      drawDonut(stats, Boolean(animate));
      drawActivity(stats, Boolean(animate));
    }
  }

  function isDashboardVisible() {
    const view = document.getElementById('view-dashboard');
    return Boolean(view && !view.hidden);
  }

  /* ------------------------------------------------------------------ *
   * Recent audits table
   * ------------------------------------------------------------------ */
  function buildBreachCell(audit) {
    const td = document.createElement('td');
    const status = String(audit.breach_status || 'not_checked');
    const badge = document.createElement('span');

    if (status === 'pwned') {
      badge.className = 'breach-badge breach-pwned';
      badge.appendChild(createIcon('alert', 'icon icon-xs'));
      badge.appendChild(document.createTextNode('Breached'));
      td.appendChild(badge);

      const count = document.createElement('span');
      count.className = 'breach-count-cell';
      count.textContent = formatInt(audit.breach_count) + '×';
      td.appendChild(count);
    } else if (status === 'clean') {
      badge.className = 'breach-badge breach-clean';
      badge.appendChild(createIcon('check', 'icon icon-xs'));
      badge.appendChild(document.createTextNode('Clean'));
      td.appendChild(badge);
    } else if (status === 'unknown') {
      badge.className = 'breach-badge breach-unknown';
      badge.textContent = 'Unavailable';
      td.appendChild(badge);
    } else {
      badge.className = 'breach-badge breach-not-checked';
      badge.textContent = 'Not checked';
      td.appendChild(badge);
    }

    return td;
  }

  function buildSourceCell(sourceValue) {
    const td = document.createElement('td');
    const source = String(sourceValue || 'manual');
    const wrap = document.createElement('span');
    wrap.className = 'source-cell';
    wrap.appendChild(createIcon(source === 'generator' ? 'sparkles' : 'key', 'icon icon-xs'));
    wrap.appendChild(document.createTextNode(SOURCE_LABELS[source] || source.charAt(0).toUpperCase() + source.slice(1)));
    td.appendChild(wrap);
    return td;
  }

  function buildEmptyRow() {
    const row = document.createElement('tr');
    row.className = 'empty-row';

    const cell = document.createElement('td');
    cell.colSpan = 7;

    const wrap = document.createElement('div');
    wrap.className = 'table-empty';
    wrap.appendChild(createIcon('database', 'icon'));

    const title = document.createElement('strong');
    title.textContent = 'No audits logged yet.';
    wrap.appendChild(title);

    const hint = document.createElement('span');
    hint.textContent = 'Run an analysis and choose “Log audit locally” to create the first record.';
    wrap.appendChild(hint);

    const link = document.createElement('a');
    link.className = 'btn btn-primary btn-sm';
    link.href = '#/analyzer';
    link.textContent = 'Audit a password';
    wrap.appendChild(link);

    cell.appendChild(wrap);
    row.appendChild(cell);
    return row;
  }

  function renderAudits(audits) {
    const tbody = els.auditsBody;
    if (!tbody) return;

    tbody.replaceChildren();
    const list = Array.isArray(audits) ? audits : [];

    if (!list.length) {
      tbody.appendChild(buildEmptyRow());
      return;
    }

    const fragment = document.createDocumentFragment();

    for (const audit of list) {
      const row = document.createElement('tr');
      row.dataset.auditId = String(audit.id);

      // Timestamp
      const timeCell = document.createElement('td');
      const time = document.createElement('time');
      time.className = 'table-time';
      time.setAttribute('datetime', String(audit.created_at || ''));
      time.setAttribute('data-utc', String(audit.created_at || ''));
      time.textContent = String(audit.created_at || '').replace('T', ' ').slice(0, 16) + ' UTC';
      timeCell.appendChild(time);
      row.appendChild(timeCell);

      // Rating
      const ratingCell = document.createElement('td');
      const rating = String(audit.rating || 'Very Weak');
      const badge = document.createElement('span');
      badge.className =
        'rating-badge rating-' + (RATING_SLUGS[rating] || rating.toLowerCase().replace(/\s+/g, '-'));
      badge.textContent = rating;
      ratingCell.appendChild(badge);
      row.appendChild(ratingCell);

      // Score
      const scoreCell = document.createElement('td');
      const score = document.createElement('span');
      score.className = 'score-cell mono';
      score.textContent = String(Math.round(numeric(audit.score)));
      const denom = document.createElement('span');
      denom.className = 'score-denom';
      denom.textContent = '/100';
      scoreCell.appendChild(score);
      scoreCell.appendChild(denom);
      row.appendChild(scoreCell);

      // Entropy
      const entropyCell = document.createElement('td');
      const entropy = document.createElement('span');
      entropy.className = 'mono';
      entropy.textContent = numeric(audit.entropy).toFixed(1);
      entropyCell.appendChild(entropy);
      entropyCell.appendChild(document.createTextNode(' '));
      const bitsUnit = document.createElement('span');
      bitsUnit.className = 'table-unit';
      bitsUnit.textContent = 'bits';
      entropyCell.appendChild(bitsUnit);
      row.appendChild(entropyCell);

      // Length
      const lengthCell = document.createElement('td');
      const length = document.createElement('span');
      length.className = 'mono';
      length.textContent = String(Math.round(numeric(audit.length)));
      lengthCell.appendChild(length);
      lengthCell.appendChild(document.createTextNode(' '));
      const lenUnit = document.createElement('span');
      lenUnit.className = 'table-unit';
      lenUnit.textContent = 'chars';
      lengthCell.appendChild(lenUnit);
      row.appendChild(lengthCell);

      // Breach + source
      row.appendChild(buildBreachCell(audit));
      row.appendChild(buildSourceCell(audit.source));

      fragment.appendChild(row);
    }

    tbody.appendChild(fragment);
    PG.refreshTimes(tbody);
  }

  /* ------------------------------------------------------------------ *
   * Local refresh, CSV export, and clear
   * ------------------------------------------------------------------ */
  function refreshDashboard(options) {
    const config = Object.assign({ manual: false, animate: false }, options || {});
    const stats = PG.activity.getStats(14);
    const records = PG.activity.getRecords();

    state.stats = stats;
    state.records = records;
    state.audits = records.slice(0, 25);

    renderStats(stats, config.animate);
    renderAudits(state.audits);
    setTableCount(stats.total);

    if (config.manual) {
      PG.toast(
        'KPIs, charts, and recent activity were re-read from this browser. No password data exists in the log.',
        'success',
        'Dashboard up to date'
      );
    }
  }

  function exportCSV() {
    const records = state.records.length ? state.records : PG.activity.getRecords();
    if (!records.length) {
      PG.toast('There is no local audit metadata to export yet.', 'warning', 'Nothing to export');
      return false;
    }

    const csv = PG.activity.toCSV(records);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'passguard-local-activity-' + new Date().toISOString().slice(0, 10) + '.csv';
    link.rel = 'noopener';
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);

    PG.toast(
      formatInt(records.length) +
        ' metadata-only ' +
        (records.length === 1 ? 'record' : 'records') +
        ' exported. The CSV contains no passwords or hashes.',
      'success',
      'CSV exported'
    );
    return true;
  }

  async function clearActivityLog() {
    const confirmed = await PG.confirmDialog({
      title: 'Clear the local activity log?',
      message:
        'This permanently removes every metadata-only audit record stored in this browser. Saved passwords in your encrypted vault are not touched. This cannot be undone.',
      confirmLabel: 'Clear log',
      cancelLabel: 'Keep log',
      danger: true
    });
    if (!confirmed) return;

    try {
      PG.activity.clear();
      PG.toast(
        'Local audit metadata was removed from this browser. Your encrypted vault was not changed.',
        'success',
        'Activity log cleared'
      );
    } catch (error) {
      PG.toast(
        (error && error.message) || 'Could not clear the local activity log.',
        'error',
        'Clear failed'
      );
    }
  }

  /* ------------------------------------------------------------------ *
   * Events
   * ------------------------------------------------------------------ */
  if (els.refreshDashboard) {
    els.refreshDashboard.addEventListener('click', () => {
      refreshDashboard({ manual: true, animate: true });
    });
  }

  if (els.refreshTable) {
    els.refreshTable.addEventListener('click', () => {
      refreshDashboard({ manual: true, animate: false });
    });
  }

  if (els.clearLogBtn) {
    els.clearLogBtn.addEventListener('click', clearActivityLog);
  }

  [els.exportAudits, els.exportAuditsFoot].forEach((button) => {
    if (!button) return;
    button.addEventListener('click', exportCSV);
  });

  document.addEventListener('pg:activity-changed', () => {
    refreshDashboard({ animate: isDashboardVisible() });
  });

  document.addEventListener('pg:view-changed', (event) => {
    if (!event.detail || event.detail.route !== 'dashboard') return;
    refreshDashboard({ animate: true });
  });

  window.addEventListener(
    'resize',
    PG.debounce(() => {
      if (!state.stats || !isDashboardVisible()) return;
      drawDonut(state.stats, false);
      drawActivity(state.stats, false);
    }, 160)
  );

  // Keep relative timestamps ("2 hr ago") accurate while the page stays open.
  window.setInterval(() => {
    if (els.auditsBody && state.audits.length) PG.refreshTimes(els.auditsBody);
  }, 60000);

  /* ------------------------------------------------------------------ *
   * Initial paint (charts are drawn once the dashboard view is shown)
   * ------------------------------------------------------------------ */
  PG.dashboard = {
    refresh: refreshDashboard,
    exportCSV: exportCSV,
    clear: clearActivityLog
  };

  refreshDashboard({ animate: false });
})();
