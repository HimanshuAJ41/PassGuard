# PassGuard

**Privacy-first password analysis, generation, breach checking, and cyber security awareness — built with Flask and vanilla JavaScript, with no server-side database.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Vanilla JS](https://img.shields.io/badge/Frontend-vanilla%20JS-f7df1e?logo=javascript&logoColor=black)](static/js)
[![Storage](https://img.shields.io/badge/Storage-browser--local-22d3ee.svg)](#privacy-and-data-flow)
[![License](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)

PassGuard is a complete cyber security awareness web app served as a **single-page
application** from one template (`templates/index.html`). It rates a password's strength in
real time, checks it against the Have I Been Pwned (HIBP) Pwned Passwords corpus using
k-Anonymity, generates strong random passwords and Diceware-style passphrases, keeps saved
passwords in a **browser-local encrypted vault**, explains the attacks behind credential
theft in an Awareness Hub, and turns metadata-only audit records into a local activity
dashboard.

Nothing sensitive is persisted on the server. Raw passwords, password hashes, saved vault
entries, and audit logs never reach the Flask backend and are never written to a database.

---

## Table of contents

- [Features](#features)
- [Routes and navigation](#routes-and-navigation)
- [Privacy and data flow](#privacy-and-data-flow)
- [Encrypted browser vault](#encrypted-browser-vault)
- [Local activity dashboard](#local-activity-dashboard)
- [How the analyzer scores passwords](#how-the-analyzer-scores-passwords)
- [Generator](#generator)
- [HIBP k-Anonymity breach check](#hibp-k-anonymity-breach-check)
- [Awareness Hub](#awareness-hub)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [API reference](#api-reference)
- [Project structure](#project-structure)
- [Tests](#tests)
- [Security notes and limitations](#security-notes-and-limitations)
- [License](#license)

---

## Features

### Single-page app (one template, hash router)

All views live in `templates/index.html` and switch client-side through hash routes, with
shared navigation, footer, toast stack, confirmation dialog, and inline SVG icon sprite.

- **Analyzer** (`#/analyzer`, default) — real-time local password scoring, breach lookup,
  local audit logging, and save-to-vault handoff.
- **Generator** (`#/generator`) — random passwords and memorable passphrases from
  `crypto.getRandomValues`.
- **Vault** (`#/vault`) — encrypted browser-local password storage using Web Crypto.
- **Awareness Hub** (`#/awareness`) — attacks, myths, defenses, phishing guide, and privacy
  model.
- **Local dashboard** (`#/dashboard`) — KPIs, charts, recent activity table, CSV export,
  and clear-log controls built entirely from browser-local metadata.

### Real-time password analyzer

- 0–100 strength score with a color-coded meter and five ratings: **Very Weak**, **Weak**,
  **Fair**, **Strong**, **Very Strong**.
- Entropy estimate in bits and an estimated offline crack time using a **100 billion
  guesses/second** GPU benchmark.
- Character-pool and unique-character snapshot, length tier (`<8`, `8–11`, `12–15`, `16+`),
  and passphrase detection.
- Pattern detectors: common passwords (with leet-speak normalization), common dictionary
  words and names, recent years, keyboard walks, ascending/descending sequences, repeated
  characters, repeated blocks, low character variety, whitespace-only input, and
  Unicode/emoji awareness.
- Actionable 8-point hardening checklist plus severity-ranked findings.
- Show/hide toggle, clear button, and three one-click samples (weak pattern, passphrase,
  Unicode + emoji).
- **Save to vault** encrypts the analyzed password in the browser; **Log audit locally**
  stores only metadata (rating, score, entropy, length, breach status/count, and source) in
  `localStorage`. Neither button sends the password to PassGuard's server.

### Secure password and passphrase generator

- **Random password mode:** length 8–64, category toggles (uppercase, lowercase, numbers,
  symbols), guaranteed inclusion of every selected category, optional exclusion of
  ambiguous characters (`0 O l 1 I`), Fisher–Yates shuffle, unbiased
  `crypto.getRandomValues` sampling.
- **Passphrase mode:** 3–8 words drawn uniformly from a bundled 512-word pool, four
  separator choices (`-`, `_`, `.`, space), optional capitalization, optional two-digit
  number (10–99), and optional trailing symbol (8 choices).
- Live entropy estimate, plain-English recommendation, copy confirmation, **Save to
  vault**, and **Analyze this password** handoff.
- Changing settings regenerates the secret. If no character category is selected in random
  mode, the stale secret is discarded and actions are disabled until a category is enabled.
- Generated secrets are never logged or transmitted.

### Encrypted browser-local vault

- AES-256-GCM authenticated encryption with a PBKDF2-SHA256 key derived from your master
  password (310,000 iterations, random 16-byte salt, random 12-byte IV, AAD
  `PassGuardVault:v1`).
- Only ciphertext and envelope metadata are written to `localStorage` under
  `passguard.vault.v1`.
- Create, unlock, lock, add, edit, delete (with confirmation), reveal/hide, copy username or
  password, search by site/username, and erase the vault.
- Pending saves from the analyzer or generator wait safely in memory while you unlock or
  create the vault; the pending password is never stored until you save the entry.
- Locks automatically when you leave the vault view, lock manually, reload, or close the
  tab; decrypted entries and the derived key are cleared from memory and DOM.
- The master password is never stored, so it cannot be reset or recovered.

### Local activity dashboard

- Built from `localStorage["passguard.activity.v1"]` — no server API, no demo rows.
- KPI cards: audits logged, average entropy, average score, weak share, strong share, and
  breach matches / share.
- Canvas doughnut chart for weak/fair/strong distribution and a 14-day audit activity bar
  chart, both redrawn when the dashboard becomes visible and given accessible labels.
- Recent activity table showing the 25 newest metadata-only records (timestamp, rating,
  score, entropy, length, breach status, source), with the full log capped at 500 records.
- One-click **Export CSV** (UTF-8 BOM, metadata columns only) and **Clear log** confirmation
  that never touches the encrypted vault.
- Hero card on the analyzer reflects the same local totals in real time.

### Cyber Security Awareness Hub

- Brute force, dictionary attacks, credential stuffing, and phishing explained in plain
  language.
- Myths vs. reality, five practical defenses (password managers, MFA, passphrases, unique
  passwords, monitoring), a phishing field guide, and PassGuard's privacy model.

### Hardened by default

- Strict Content-Security-Policy (`script-src 'self'`), `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and HSTS on HTTPS.
- No external frontend dependencies, CDNs, fonts, or trackers; all scripts, styles, and SVG
  icons are local. No inline scripts.
- Server-side request validation, a 32 KB request size cap, and per-IP rate limiting for
  the HIBP proxy.
- Responsive dark-mode UI with reduced-motion and focus-visible support.

---

## Routes and navigation

| View | Hash route | Server path (legacy redirect) | Title |
| --- | --- | --- | --- |
| Analyzer (default) | `#/analyzer` | `/` | PassGuard · Test, fix, and understand your passwords |
| Generator | `#/generator` | `/generator` → `/#/generator` (302) | PassGuard · Password & passphrase generator |
| Vault | `#/vault` | `/vault` → `/#/vault` (302) | PassGuard · Encrypted browser vault |
| Awareness Hub | `#/awareness` | `/awareness` → `/#/awareness` (302) | PassGuard · Cyber Security Awareness Hub |
| Dashboard | `#/dashboard` | `/dashboard` → `/#/dashboard` (302) | PassGuard · Local activity dashboard |

Section anchors use the format `#/<route>#<anchor>`:

- Analyzer: `#/analyzer#analyzer`, `#/analyzer#privacy-model`
- Awareness Hub: `#/awareness#attacks`, `#/awareness#myths`, `#/awareness#defenses`,
  `#/awareness#phishing`, `#/awareness#privacy`

The router also canonicalizes legacy bare hashes such as `#generator`, `#vault`, `#attacks`,
`#privacy`, or `#privacy-model` to their modern route + anchor form. `#privacy` belongs to
the Awareness Hub privacy section; the analyzer privacy explanation uses
`#/analyzer#privacy-model`.

Error pages (404/405/413/500) render inside the same `index.html` template. On a non-root
path those pages have no `[data-view]` elements, so clicks on their links
(`#/analyzer`, `#/dashboard`) are caught by `main.js` and redirected to the SPA root with
the normalized hash.

---

## Privacy and data flow

```text
┌───────────────────────────────────────────────────────────────────────────┐
│ Browser (HTML5 + CSS3 + vanilla JS, CSP: script-src 'self')               │
│                                                                           │
│  core.js ──────── pure analysis engine (entropy, detectors, scoring)      │
│  analyzer.js ──── analyzer UI, debounced HIBP lookup, local audit log,    │
│                   save-to-vault handoff                                   │
│  hibp.js ──────── SHA-1 → 5-char prefix → local suffix match              │
│  generator.js ─── CSPRNG password / passphrase generator                  │
│  wordlist.js ──── bundled 512-word passphrase pool                        │
│  activity.js ──── metadata-only localStorage log + stats + CSV helpers    │
│  vault.js ─────── PBKDF2 + AES-GCM encrypted localStorage vault           │
│  dashboard.js ─── local KPIs, canvas charts, table, CSV, clear log        │
│  main.js ──────── hash router, navigation, toasts, modal, clipboard, hero │
└───────────────┬───────────────────────────────────────┬───────────────────┘
                │ 5-char SHA-1 prefix only              │ 5-char SHA-1 prefix
                │ (direct, then proxy fallback)         │ (only when direct fails)
                ▼                                       ▼
┌───────────────────────────────────────┐   ┌───────────────────────────────┐
│ Flask app (app.py)                    │   │ api.pwnedpasswords.com        │
│  GET / → templates/index.html         │   │ /range/{prefix}               │
│  GET /health                          │   │ Add-Padding: true             │
│  GET /api/hibp/range/<5-hex-prefix>   │   └───────────────▲───────────────┘
│  Legacy 302 redirects                 │                   │
│  No database, no password storage     │───────────────────┘
└───────────────────────────────────────┘  (proxy forwards prefix, caches 6h)
```

| Data | Where it lives | Sent to PassGuard server? |
| --- | --- | --- |
| Raw password being analyzed | Analyzer input / JS closure only | **Never** |
| Strength score, entropy, pattern results | Browser memory only | **Never** |
| SHA-1 of password | Computed in browser memory | **Never** (only first 5 hex characters go to HIBP or the local proxy) |
| Saved vault entries (site, username, password, notes) | Browser `localStorage` as AES-256-GCM ciphertext only | **Never** |
| Vault master password | Never stored anywhere | **Never** |
| Activity metadata (id, timestamp, rating, score, entropy, length, breach status/count, source) | Browser `localStorage["passguard.activity.v1"]` (max 500 records) | **Never** |
| Generated passwords / passphrases | Browser memory until copied, analyzed, or saved | **Never** |

There is no server-side database, no server-side audit log, no account system, and no
cookie-based tracking. Restarting the Flask server loses nothing because the server stores
nothing about users.

---

## Encrypted browser vault

The vault lives entirely in the browser and is implemented in `static/js/vault.js` using
the Web Crypto API.

| Property | Value |
| --- | --- |
| Storage key | `localStorage["passguard.vault.v1"]` |
| Envelope fields | `version`, `kdf`, `cipher`, `iterations`, `salt`, `iv`, `ciphertext`, `updatedAt` |
| Key derivation | PBKDF2-SHA256, 310,000 iterations (accepted range 100,000–2,000,000) |
| Salt / IV | 16-byte random salt, 12-byte random IV |
| Cipher | AES-256-GCM with AAD `PassGuardVault:v1` |
| Master password minimum | 8 characters (a long passphrase is recommended) |
| Entry limits | 500 entries; site ≤ 120 chars, username ≤ 200, password ≤ 512, notes ≤ 500 |

What is stored is a single ciphertext blob: site names, usernames, passwords, and notes are
all inside the encrypted payload, so none of them appear in plaintext in `localStorage`.

Lifecycle:

1. **Create** — choose a master password (entered twice). The browser derives the key,
   generates a fresh salt/IV, and writes only the encrypted empty vault.
2. **Unlock** — the master password derives the key again and decrypts entries into memory
   for this tab only. A wrong master password or damaged payload shows an inline error
   without changing stored data.
3. **Use** — add, edit, delete, search, reveal/hide, and copy username/password. Every
   change re-encrypts the full vault with a fresh IV.
4. **Lock / leave** — clicking **Lock vault**, navigating to another view, reloading, or
   closing the tab clears decrypted entries and the derived key from memory and DOM. The
   ciphertext stays in `localStorage` for the next unlock.
5. **Erase** — permanently removes `passguard.vault.v1` after confirmation. There is no
   server copy or recovery mechanism.

Important limits:

- The vault is scoped to **this browser profile on this device**. It is not synced to
  Chrome/Google Password Manager, other browsers, other devices, or the PassGuard server.
- Clearing site data / browser storage deletes the vault permanently.
- The master password is never stored or transmitted, so **it cannot be reset or
  recovered**. Use a long passphrase you do not use anywhere else and keep independent
  backups of critical credentials.
- This is a focused local tool for awareness and everyday use; it is not a replacement for
  a full password manager with encrypted backup and cross-device sync.

---

## Local activity dashboard

Every time you choose **Log audit locally** in the analyzer, only non-secret metadata is
appended to `localStorage["passguard.activity.v1"]`:

```json
{
  "id": "…",
  "created_at": "2026-12-18T08:06:14.134Z",
  "rating": "Strong",
  "score": 78,
  "entropy": 65.4,
  "length": 20,
  "breach_status": "clean",
  "breach_count": 0,
  "source": "manual"
}
```

- `source` is `manual` or `generator` (set when a generated secret is handed to the analyzer
  and logged).
- Records are validated and normalized on write and read; unknown fields are ignored, and
  the log is capped at **500** newest records.
- **No password, password hash, salt, encryption key, or account identifier is ever part
  of the record format.** The client never sends activity records to the server.
- The dashboard computes 14-day activity and all-time KPIs directly from the log, shows the
  25 newest records in the table, draws charts locally on `<canvas>`, exports CSV with a
  UTF-8 BOM, and clears the log only after an explicit confirmation.
- Clearing the activity log only removes `passguard.activity.v1`; the encrypted vault is
  untouched.

---

## How the analyzer scores passwords

`static/js/core.js` is a pure, deterministic scoring engine shared by the analyzer UI:

1. **Entropy estimation** — estimates bits from character pools, length, and pattern
   penalties; recognizes passphrases, leet-speak, and Unicode/emoji input.
2. **Pattern detection** — flags common passwords, dictionary words and names, recent
   years, keyboard walks (`qwerty`, `asdf`), sequential characters (`123`, `abc`), repeated
   characters and blocks, and low-variety inputs.
3. **Crack-time estimate** — converts entropy to an offline guessing estimate at **100
   billion guesses/second** and labels it from instant to centuries.
4. **Score and rating** — combines entropy and findings into a 0–100 score mapped to five
   ratings, with an 8-point hardening checklist and severity-ranked pattern alerts.
5. **Privacy** — scoring runs synchronously in the browser; the password never leaves the
   page.

The analyzer offers three samples (weak pattern, passphrase, Unicode + emoji) and a
show/hide toggle. Above the results, it shows whether the password was found in breach
data, and the **Save to vault** / **Log audit locally** actions operate entirely in the
browser.

---

## Generator

`static/js/generator.js` uses only `crypto.getRandomValues`:

- **Random password:** length slider 8–64, category toggles, unambiguous category
  inclusion, optional ambiguous-character exclusion, unbiased sampling and Fisher–Yates
  shuffle. Each generated value is guaranteed to include at least one character from every
  selected category.
- **Passphrase:** 3–8 words from the bundled 512-word list (`wordlist.js`), separator
  choice, optional capitalization, optional two-digit number, optional trailing symbol.
  Entropy is based on 9 bits per word plus extras.

Live entropy bits and a plain-English strength recommendation update as you change options.
**Generate** creates a new secret; **Copy** copies it with a clipboard-fallback message;
**Save to vault** routes it through the encrypted vault's pending-save flow; **Analyze this
password** hands it to the analyzer, where local checks run immediately and a subsequent
**Log audit locally** records its source as `generator`.

---

## HIBP k-Anonymity breach check

The breach check in `static/js/hibp.js` never sends a full password or full hash anywhere:

1. The browser computes SHA-1 of the password locally using Web Crypto, with a pure-JS
   fallback when Web Crypto digest is unavailable.
2. Only the **first 5 hexadecimal characters** of the hash are sent as a range request.
3. The returned suffix list is compared locally against the remaining 35 hex characters,
   and the exposure count is read from the matching line.
4. The browser first attempts a direct request to `https://api.pwnedpasswords.com/range/…`
   (allowed by CSP `connect-src`). If that fails due to CORS, network, or rate limiting, it
   falls back to PassGuard's proxy at `/api/hibp/range/<prefix>`.
5. Network failures, rate limits, and timeouts are surfaced as friendly messages without
   blocking local strength analysis; the result can be retried manually.

The proxy in `app.py`:

- Accepts only exactly 5 hexadecimal characters.
- Forwards `Add-Padding: true` to HIBP to reduce response-size leakage.
- Caches successful range responses in memory for 6 hours (up to 512 entries) and marks
  responses with `X-HIBP-Cache: hit|miss`.
- Applies a per-IP sliding-window limit of 120 requests per 60 seconds and returns JSON
  errors (`429` with `Retry-After`, `504` on upstream timeout, `502` on upstream failure)
  with `Cache-Control: no-store`.

---

## Awareness Hub

The Awareness Hub (`#/awareness`) is an in-app field guide covering:

- **Attacks:** brute force, dictionary attacks, credential stuffing, and phishing, each
  with how it works and how to break the attack.
- **Myths vs. reality:** common password myths and what the data says instead.
- **Defenses:** five practical habits — password managers, MFA, passphrases, unique
  passwords, and breach monitoring.
- **Phishing guide:** annotated example email and practical verification steps.
- **Privacy model:** local analysis, k-anonymity, browser-only activity metadata, and the
  encrypted local vault.

---

## Getting started

Requirements: **Python 3.10+** (tested on Python 3.14) and a modern browser with Web Crypto
and `localStorage`.

```bash
# 1. Create and activate a virtual environment
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Open <http://127.0.0.1:5000>.

`requirements.txt` contains only:

- `Flask>=3.1,<4.0`
- `requests>=2.32,<3.0`
- `waitress>=3.0,<4.0`

There is no database dependency, no migration step, and no state to clean up between runs.

### Production-style serve (Windows/Linux)

```bash
waitress-serve --listen=127.0.0.1:5000 app:app
```

The browser local vault and activity log are per-browser-profile, so changing the server
address or port keeps the data available under that origin (browser storage is scoped to
the scheme + host + port).

---

## Configuration

| Setting | Default | How to change |
| --- | --- | --- |
| Host | `127.0.0.1` | `HOST` environment variable when running `python app.py` |
| Port | `5000` | `PORT` environment variable |
| Flask debug | off (`0`) | `FLASK_DEBUG=1` |
| Max request body | 32 KB | `MAX_CONTENT_LENGTH` in app config |
| HIBP timeout | 6 seconds | `HIBP_TIMEOUT` in app config (or `create_app({"HIBP_TIMEOUT": …})`) |
| HIBP range cache | 6 hours / 512 entries | Constants in `app.py` |
| HIBP proxy limit | 120 requests / 60 s per IP | `SlidingWindowLimiter` setup in `create_app` |

Front-end limits live in `vault.js` and `activity.js` (vault entries max 500, activity
records max 500, dashboard table shows the newest 25).

---

## API reference

The server exposes only the app shell, health check, and the HIBP range proxy. All former
server-side audit/stats/demo endpoints were removed and return JSON `404` errors.

### `GET /`

Renders `templates/index.html` for the single-page app.

### `GET /health`

Returns JSON (never cached):

```json
{
  "status": "ok",
  "app": "PassGuard",
  "version": "2.0.0",
  "storage": "browser-local",
  "time": "2026-12-18T08:11:24Z"
}
```

### `GET /api/hibp/range/<prefix>`

- `<prefix>` must be exactly 5 hexadecimal characters (case-insensitive).
- Success returns HIBP's `text/plain` range list with `X-HIBP-Cache: hit|miss`,
  `Cache-Control: no-store`, and `Access-Control-Allow-Origin: *`.
- Errors return JSON: `{"ok": false, "error": "..."}`:
  - `400` invalid prefix
  - `429` per-IP rate limit or upstream rate limiting (may include `Retry-After`)
  - `502` upstream failure/unexpected status
  - `504` upstream timeout

### Legacy redirects

| Request | Response |
| --- | --- |
| `GET /awareness` | `302` → `/#/awareness` |
| `GET /dashboard` | `302` → `/#/dashboard` |
| `GET /generator` | `302` → `/#/generator` |
| `GET /vault` | `302` → `/#/vault` |

### Error behavior

- Requests under `/api/` receive JSON errors (`404`, `405`, `413`, `500`).
- Other paths receive an HTML error page rendered with `templates/index.html` and an
  `error` context, with links back to `#/analyzer` and `#/dashboard`.
- Responses include security headers: `Content-Security-Policy`, `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Strict-Transport-Security`
  on secure requests.

---

## Project structure

```text
PassGuard/
├── app.py                     # Flask app factory: single template, /health, HIBP proxy, redirects, errors, headers
├── requirements.txt           # Flask, requests, waitress
├── templates/
│   └── index.html             # Single-page app template with all five views, vault DOM, error block, footer
├── static/
│   ├── css/
│   │   └── style.css          # Dark-mode responsive design, SPA views, vault, dashboard, accessibility
│   ├── img/
│   │   └── favicon.svg
│   └── js/
│       ├── main.js            # Hash router, navigation, toasts, modal, clipboard, hero stats, error-link fallback
│       ├── core.js            # Pure analyzer/scoring engine
│       ├── hibp.js            # Local SHA-1 + k-Anonymity range lookup (direct, then proxy)
│       ├── vault.js           # Web Crypto PBKDF2 + AES-GCM encrypted localStorage vault
│       ├── activity.js        # Metadata-only localStorage activity log, stats, CSV
│       ├── analyzer.js        # Analyzer UI, local audit logging, vault save handoff
│       ├── wordlist.js        # Bundled 512-word passphrase pool
│       ├── generator.js       # Random password + passphrase generator UI
│       └── dashboard.js       # Local dashboard KPIs, canvas charts, table, export, clear
├── tests/
│   └── test_app.py            # 42 backend/template/privacy tests (unittest)
├── LICENSE
└── README.md
```

Scripts load with `defer` in this order: `main.js`, `core.js`, `hibp.js`, `vault.js`,
`activity.js`, `analyzer.js`, `wordlist.js`, `generator.js`, `dashboard.js`. There are no
inline scripts.

---

## Tests

Run the test suite with the standard library runner:

```bash
python -m unittest discover -s tests -v
```

The 42 tests in `tests/test_app.py` use `unittest`, Flask's test client, and mocked
`requests` calls. They cover:

- Single-template rendering and required DOM IDs; script order, `defer`, and no inline
  scripts.
- Absence of database imports/artifacts and server-side password or audit persistence
  (including a subprocess check).
- Security headers and CSP.
- `/health` payload, legacy 302 redirects, removed API endpoints returning JSON `404`,
  JSON API method errors, and HTML error pages (404/405/413/500).
- HIBP proxy prefix validation, caching headers, upstream error mapping, and per-IP rate
  limiting/isolation.
- In-memory cache and limiter helpers, app factory, and module globals.

The browser-side JS was additionally syntax-checked and exercised end-to-end (analyzer,
HIBP lookup, generator, vault encryption/lock/unlock, local dashboard, CSV export, clear
log, responsive layouts at mobile/tablet/desktop widths) during development.

---

## Security notes and limitations

- **Client-side encryption boundary.** The vault protects data at rest in `localStorage`.
  Like any browser-local secret store, it cannot defend against a compromised browser,
  malicious extensions, injected script executing with page privileges, or an attacker who
  controls the unlocked tab. The strict CSP (`script-src 'self'`, no inline scripts) and
  the absence of third-party frontend assets reduce that surface.
- **Unrecoverable master password.** There is no recovery key, email reset, or server copy.
  If you forget the master password or clear site data, saved entries are gone.
- **Per-browser storage.** Vault entries and activity records do not sync across browsers,
  profiles, or devices. They are stored per origin (scheme, host, port).
- **Metadata is not encrypted.** Activity records intentionally store rating, score,
  entropy, length, breach status/count, timestamp, and source in plain `localStorage`. They
  never contain passwords, hashes, salts, or account identifiers.
- **HIBP prefix disclosure.** A breach lookup inevitably reveals the 5-character SHA-1
  prefix to the party answering the range query (HIBP directly, or PassGuard's proxy which
  forwards it to HIBP). The full password and full hash are never transmitted.
- **Optional network lookup.** Breach checking is the only feature that contacts the
  network. If offline or blocked, local scoring, generation, vault, dashboard, and
  awareness content continue to work; the analyzer shows a retry option.
- **In-memory rate limiting.** The HIBP proxy's limiter and cache are per-process and reset
  on restart. For a multi-worker deployment, put a shared limiter/cache in front or accept
  per-worker limits.
- **Browser support.** The vault requires Web Crypto (`crypto.subtle`) and `localStorage`;
  otherwise the vault view shows an "unavailable" panel. The generator requires
  `crypto.getRandomValues`.
- **Not a full password manager.** PassGuard is designed for privacy-first awareness and
  everyday local use. Use a dedicated password manager with encrypted backup and
  cross-device sync for critical accounts.

---

## License

MIT — see [LICENSE](LICENSE).
