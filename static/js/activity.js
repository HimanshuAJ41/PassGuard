/*
 * PassGuard local activity log
 * ----------------------------
 * The dashboard is powered entirely by a deliberately tiny, metadata-only log
 * kept in this browser's localStorage. There is no server API and no database.
 *
 * A record may contain:
 *   id, created_at, rating, score, entropy, length, breach_status,
 *   breach_count, source
 *
 * It must never contain a password, passphrase, hash, salt, key, email
 * address, or anything else that could reconstruct a secret. Nothing here is
 * transmitted to the server.
 */
(function () {
  'use strict';

  const PG = (window.PassGuard = window.PassGuard || {});

  const STORAGE_KEY = 'passguard.activity.v1';
  const MAX_RECORDS = 500;
  const DEFAULT_DAYS = 14;
  const DAY_MS = 24 * 60 * 60 * 1000;

  const RATINGS = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  const BREACH_STATUSES = new Set(['clean', 'pwned', 'unknown', 'not_checked']);
  const SOURCES = new Set(['manual', 'generator', 'import']);

  /* ------------------------------------------------------------------ *
   * Small validation helpers
   * ------------------------------------------------------------------ */
  function numeric(value) {
    const parsed = typeof value === 'number' ? value : Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }

  function clamp(value, low, high) {
    return Math.min(high, Math.max(low, value));
  }

  function round(value, digits) {
    const factor = Math.pow(10, digits);
    return Math.round(value * factor) / factor;
  }

  function parseIsoDate(value) {
    const text = String(value || '').trim();
    if (!text) return null;
    const normalized = /[zZ]|[+-]\d{2}:?\d{2}$/.test(text) ? text : text + 'Z';
    const date = new Date(normalized);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function storageAvailable() {
    try {
      const probe = '__passguard_probe__';
      window.localStorage.setItem(probe, '1');
      window.localStorage.removeItem(probe);
      return true;
    } catch (error) {
      return false;
    }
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

  function ratingForScore(score) {
    if (score < 20) return 'Very Weak';
    if (score < 40) return 'Weak';
    if (score < 60) return 'Fair';
    if (score < 80) return 'Strong';
    return 'Very Strong';
  }

  function normalizeRecord(raw, options) {
    const config = options || {};
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;

    const score = numeric(raw.score);
    const entropy = numeric(raw.entropy);
    const length = numeric(raw.length);
    if (score === null || entropy === null || length === null) return null;

    const created = config.fresh
      ? new Date()
      : parseIsoDate(raw.created_at);
    if (!created) return null;

    const safeScore = Math.round(clamp(score, 0, 100));
    const safeEntropy = round(clamp(entropy, 0, 200), 2);
    const safeLength = Math.round(clamp(length, 1, 256));
    const breachStatus = BREACH_STATUSES.has(raw.breach_status)
      ? raw.breach_status
      : 'not_checked';
    const breachCountRaw = numeric(raw.breach_count);
    const breachCount =
      breachStatus === 'pwned'
        ? Math.round(clamp(breachCountRaw === null ? 0 : breachCountRaw, 0, 2147483647))
        : 0;
    const source = SOURCES.has(raw.source) ? raw.source : 'manual';
    const id =
      typeof raw.id === 'string' && raw.id.trim()
        ? raw.id.trim().slice(0, 80)
        : createId();

    return {
      id: id,
      created_at: created.toISOString(),
      rating: ratingForScore(safeScore),
      score: safeScore,
      entropy: safeEntropy,
      length: safeLength,
      breach_status: breachStatus,
      breach_count: breachCount,
      source: source
    };
  }

  function sortRecords(records) {
    return records.slice().sort((a, b) => {
      const left = Date.parse(b.created_at);
      const right = Date.parse(a.created_at);
      if (left !== right) return left - right;
      return String(b.id).localeCompare(String(a.id));
    });
  }

  /* ------------------------------------------------------------------ *
   * Storage
   * ------------------------------------------------------------------ */
  function getRecords() {
    if (!storageAvailable()) return [];

    let raw = null;
    try {
      raw = window.localStorage.getItem(STORAGE_KEY);
    } catch (error) {
      return [];
    }
    if (!raw) return [];

    let parsed = null;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      return [];
    }
    if (!Array.isArray(parsed)) return [];

    const records = [];
    for (const item of parsed) {
      const normalized = normalizeRecord(item, { fresh: false });
      if (normalized) records.push(normalized);
      if (records.length >= MAX_RECORDS) break;
    }
    return sortRecords(records);
  }

  function persistRecords(records) {
    if (!storageAvailable()) {
      throw new Error(
        'Browser storage is unavailable. Local activity cannot be saved in this browser.'
      );
    }
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(records));
  }

  function notifyChange() {
    if (typeof document === 'undefined' || typeof CustomEvent !== 'function') return;
    let stats = null;
    try {
      stats = getStats(DEFAULT_DAYS);
    } catch (error) {
      stats = null;
    }
    document.dispatchEvent(
      new CustomEvent('pg:activity-changed', {
        detail: { stats: stats }
      })
    );
  }

  function record(metadata) {
    const normalized = normalizeRecord(metadata, { fresh: true });
    if (!normalized) {
      throw new Error('Invalid audit metadata. Nothing was saved.');
    }

    const existing = getRecords();
    const next = [normalized, ...existing].slice(0, MAX_RECORDS);
    persistRecords(next);
    notifyChange();
    return normalized;
  }

  function clear() {
    if (!storageAvailable()) {
      throw new Error('Browser storage is unavailable. Nothing could be cleared.');
    }
    window.localStorage.removeItem(STORAGE_KEY);
    notifyChange();
  }

  /* ------------------------------------------------------------------ *
   * Aggregation for the dashboard and hero stats
   * ------------------------------------------------------------------ */
  function isoDay(date) {
    return date.toISOString().slice(0, 10);
  }

  function percent(value, total) {
    if (!total) return 0;
    return round((value / total) * 100, 1);
  }

  function getStats(days) {
    const requested = Math.round(numeric(days) || DEFAULT_DAYS);
    const windowDays = Math.round(clamp(requested, 7, 30));
    const records = getRecords();
    const total = records.length;

    const ratings = {
      'Very Weak': 0,
      Weak: 0,
      Fair: 0,
      Strong: 0,
      'Very Strong': 0
    };
    const sources = { manual: 0, generator: 0, import: 0 };
    let scoreSum = 0;
    let entropySum = 0;
    let lengthSum = 0;
    let breached = 0;

    const today = new Date();
    const todayUtc = Date.UTC(
      today.getUTCFullYear(),
      today.getUTCMonth(),
      today.getUTCDate()
    );
    const dailyKeys = [];
    const dailyCounts = new Map();

    for (let offset = windowDays - 1; offset >= 0; offset -= 1) {
      const key = isoDay(new Date(todayUtc - offset * DAY_MS));
      dailyKeys.push(key);
      dailyCounts.set(key, 0);
    }

    for (const item of records) {
      scoreSum += item.score;
      entropySum += item.entropy;
      lengthSum += item.length;
      ratings[item.rating] += 1;
      sources[item.source] = (sources[item.source] || 0) + 1;
      if (item.breach_status === 'pwned') breached += 1;

      const day = String(item.created_at).slice(0, 10);
      if (dailyCounts.has(day)) {
        dailyCounts.set(day, dailyCounts.get(day) + 1);
      }
    }

    const weak = ratings['Very Weak'] + ratings.Weak;
    const fair = ratings.Fair;
    const strong = ratings.Strong + ratings['Very Strong'];

    return {
      total: total,
      live_count: total,
      demo_count: 0,
      days: windowDays,
      avg_score: total ? round(scoreSum / total, 1) : 0,
      avg_entropy: total ? round(entropySum / total, 2) : 0,
      avg_length: total ? round(lengthSum / total, 1) : 0,
      weak: weak,
      fair: fair,
      strong: strong,
      breached: breached,
      weak_pct: percent(weak, total),
      fair_pct: percent(fair, total),
      strong_pct: percent(strong, total),
      breach_pct: percent(breached, total),
      ratings: ratings,
      sources: sources,
      daily: dailyKeys.map((date) => ({ date: date, count: dailyCounts.get(date) || 0 })),
      storage: 'browser-local',
      generated_at: new Date().toISOString()
    };
  }

  /* ------------------------------------------------------------------ *
   * CSV export
   * ------------------------------------------------------------------ */
  function csvCell(value) {
    const text = String(value == null ? '' : value);
    if (/[",\r\n]/.test(text)) {
      return '"' + text.replace(/"/g, '""') + '"';
    }
    return text;
  }

  function toCSV(records) {
    const list = Array.isArray(records) ? records : getRecords();
    const header = [
      'id',
      'created_at_utc',
      'rating',
      'score',
      'entropy_bits',
      'length',
      'breach_status',
      'breach_count',
      'source'
    ];
    const lines = [header.join(',')];
    for (const item of list) {
      lines.push(
        [
          item.id,
          item.created_at,
          item.rating,
          item.score,
          Number(item.entropy).toFixed(2),
          item.length,
          item.breach_status,
          item.breach_count,
          item.source
        ]
          .map(csvCell)
          .join(',')
      );
    }
    return '\ufeff' + lines.join('\r\n') + '\r\n';
  }

  PG.activity = {
    STORAGE_KEY: STORAGE_KEY,
    MAX_RECORDS: MAX_RECORDS,
    RATINGS: RATINGS.slice(),
    getRecords: getRecords,
    record: record,
    clear: clear,
    getStats: getStats,
    toCSV: toCSV,
    ratingForScore: ratingForScore,
    isStorageAvailable: storageAvailable
  };
})();
