/*
 * PassGuard HIBP client
 * ---------------------
 * Privacy-first Have I Been Pwned Pwned Passwords lookup using k-Anonymity.
 *
 *   1. SHA-1 is computed locally (Web Crypto, with a pure-JS fallback for
 *      non-secure contexts or older browsers).
 *   2. Only the first 5 hex characters of the hash are sent to the range API.
 *   3. The returned suffix list is compared against the remaining 35 chars
 *      locally. The full hash and the raw password never leave the device.
 *
 * Direct browser -> api.pwnedpasswords.com is attempted first. If CORS,
 * network, or rate limits block it, the same 5-character prefix is sent to
 * PassGuard's caching proxy instead. No additional secret is disclosed.
 */
(function () {
  'use strict';

  const PG = (window.PassGuard = window.PassGuard || {});
  const RANGE_URL = 'https://api.pwnedpasswords.com/range/';
  const PROXY_URL = '/api/hibp/range/';
  const CACHE_TTL_MS = 6 * 60 * 60 * 1000;
  const MAX_CACHE_ENTRIES = 200;
  const FETCH_TIMEOUT_MS = 7000;

  const rangeCache = new Map(); // prefix -> { expires, entries: Map<suffix, count> }
  const inflight = new Map(); // prefix -> Promise<Map>

  /* ------------------------------------------------------------------ *
   * SHA-1
   * ------------------------------------------------------------------ */
  function bytesToHex(bytes) {
    let out = '';
    for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
    return out.toUpperCase();
  }

  function sha1Fallback(bytes) {
    // Classic SHA-1 over a UTF-8 byte array. Used only when SubtleCrypto is
    // unavailable (for example, an app served over plain HTTP on a LAN).
    const totalLength = Math.ceil((bytes.length + 9) / 64) * 64;
    const buffer = new Uint8Array(totalLength);
    buffer.set(bytes);
    buffer[bytes.length] = 0x80;

    const view = new DataView(buffer.buffer);
    const bitLength = bytes.length * 8;
    const high = Math.floor(bitLength / 0x100000000);
    const low = bitLength >>> 0;
    view.setUint32(totalLength - 8, high, false);
    view.setUint32(totalLength - 4, low, false);

    let h0 = 0x67452301;
    let h1 = 0xefcdab89;
    let h2 = 0x98badcfe;
    let h3 = 0x10325476;
    let h4 = 0xc3d2e1f0;
    const words = new Uint32Array(80);

    for (let offset = 0; offset < totalLength; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        words[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 80; i += 1) {
        const value = words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16];
        words[i] = (value << 1) | (value >>> 31);
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;

      for (let i = 0; i < 80; i += 1) {
        let f;
        let k;
        if (i < 20) {
          f = (b & c) | (~b & d);
          k = 0x5a827999;
        } else if (i < 40) {
          f = b ^ c ^ d;
          k = 0x6ed9eba1;
        } else if (i < 60) {
          f = (b & c) | (b & d) | (c & d);
          k = 0x8f1bbcdc;
        } else {
          f = b ^ c ^ d;
          k = 0xca62c1d6;
        }
        const temp = (((a << 5) | (a >>> 27)) + f + e + k + words[i]) >>> 0;
        e = d;
        d = c;
        c = ((b << 30) | (b >>> 2)) >>> 0;
        b = a;
        a = temp;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
    }

    return [h0, h1, h2, h3, h4]
      .map((part) => part.toString(16).padStart(8, '0'))
      .join('')
      .toUpperCase();
  }

  async function sha1Hex(text) {
    const bytes = new TextEncoder().encode(text);
    if (window.crypto && window.crypto.subtle && window.isSecureContext) {
      try {
        const digest = await window.crypto.subtle.digest('SHA-1', bytes);
        return bytesToHex(new Uint8Array(digest));
      } catch (error) {
        // Fall through to the dependency-free implementation.
      }
    }
    return sha1Fallback(bytes);
  }

  /* ------------------------------------------------------------------ *
   * Range fetching and parsing
   * ------------------------------------------------------------------ */
  function parseRange(text) {
    const entries = new Map();
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (line.length < 37) continue;
      const separator = line.indexOf(':');
      if (separator !== 35) continue;
      const suffix = line.slice(0, 35).toUpperCase();
      const count = Number.parseInt(line.slice(separator + 1), 10);
      if (/^[A-F0-9]{35}$/.test(suffix) && Number.isFinite(count) && count > 0) {
        entries.set(suffix, count);
      }
    }
    return entries;
  }

  async function fetchWithTimeout(url, options) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      return await fetch(url, Object.assign({}, options, { signal: controller.signal }));
    } finally {
      clearTimeout(timer);
    }
  }

  async function fetchDirect(prefix) {
    // No custom headers here: this avoids a CORS preflight. k-Anonymity is
    // already enforced by sending only the 5-character prefix.
    const response = await fetchWithTimeout(RANGE_URL + prefix, {
      method: 'GET',
      mode: 'cors',
      cache: 'no-store',
      credentials: 'omit'
    });
    if (!response.ok) {
      const error = new Error('HIBP range request failed with HTTP ' + response.status);
      error.status = response.status;
      throw error;
    }
    return response.text();
  }

  async function fetchProxy(prefix) {
    const response = await fetchWithTimeout(PROXY_URL + prefix, {
      method: 'GET',
      headers: { Accept: 'text/plain' },
      cache: 'no-store',
      credentials: 'same-origin'
    });
    if (!response.ok) {
      let message = 'The breach service is unavailable right now.';
      try {
        const payload = await response.json();
        if (payload && payload.error) message = payload.error;
      } catch (error) {
        // Keep the generic message when the proxy response is not JSON.
      }
      const error = new Error(message);
      error.status = response.status;
      throw error;
    }
    return response.text();
  }

  function trimCache() {
    while (rangeCache.size > MAX_CACHE_ENTRIES) {
      const oldest = rangeCache.keys().next().value;
      rangeCache.delete(oldest);
    }
  }

  async function loadRange(prefix) {
    const cached = rangeCache.get(prefix);
    if (cached && cached.expires > Date.now()) return cached;

    if (inflight.has(prefix)) return inflight.get(prefix);

    const task = (async () => {
      let text = null;
      let source = 'direct';
      let directError = null;

      try {
        text = await fetchDirect(prefix);
      } catch (error) {
        directError = error;
      }

      if (text === null) {
        try {
          text = await fetchProxy(prefix);
          source = 'proxy';
        } catch (proxyError) {
          const friendly = new Error(
            'The breach service could not be reached. Your password was still analyzed locally.'
          );
          friendly.status = proxyError.status || (directError && directError.status) || 0;
          friendly.cause = proxyError;
          throw friendly;
        }
      }

      const entry = {
        expires: Date.now() + CACHE_TTL_MS,
        entries: parseRange(text),
        source
      };
      rangeCache.set(prefix, entry);
      trimCache();
      return entry;
    })();

    inflight.set(prefix, task);
    try {
      return await task;
    } finally {
      inflight.delete(prefix);
    }
  }

  /* ------------------------------------------------------------------ *
   * Public API
   * ------------------------------------------------------------------ */
  async function checkPassword(password) {
    if (typeof password !== 'string' || password.length === 0) {
      throw new Error('Enter a password before checking breaches.');
    }

    const hash = await sha1Hex(password);
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);
    const entry = await loadRange(prefix);
    const count = entry.entries.get(suffix) || 0;

    return {
      status: count > 0 ? 'pwned' : 'clean',
      count,
      prefix,
      source: entry.source,
      checkedAt: new Date().toISOString()
    };
  }

  PG.hibp = {
    checkPassword,
    sha1Hex,
    // Exposed for automated tests / diagnostics. It accepts UTF-8 text.
    _sha1Fallback: (text) => sha1Fallback(new TextEncoder().encode(text))
  };
})();
