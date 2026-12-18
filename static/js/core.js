/*
 * PassGuard analysis engine
 * -------------------------
 * Pure, dependency-free password evaluation that runs entirely in the browser.
 * It never transmits, logs, or persists the password it is given.
 *
 * The returned object intentionally contains no `password` field: downstream
 * code only receives derived metadata (score, entropy, patterns, checklist).
 */
(function () {
  'use strict';

  const PG = (window.PassGuard = window.PassGuard || {});

  /* ------------------------------------------------------------------ *
   * Reference data
   * ------------------------------------------------------------------ */
  const COMMON_PASSWORDS = new Set([
    'password', '123456', '123456789', '12345678', '12345', '1234567',
    'qwerty', 'abc123', 'password1', 'password123', 'admin', '111111',
    '123123', 'letmein', 'welcome', 'monkey', 'dragon', 'iloveyou',
    'trustno1', 'sunshine', 'master', 'shadow', 'football', 'baseball',
    'superman', 'batman', 'princess', 'login', 'passw0rd', 'p@ssw0rd',
    'qwerty123', '1q2w3e4r', '1qaz2wsx', '654321', '123321', '000000',
    '666666', '888888', '121212', '112233', '987654321', '123qwe',
    'qwe123', 'asdfgh', 'zxcvbnm', '1q2w3e', 'password!', 'admin123',
    'root', 'toor', 'guest', 'changeme', 'secret', 'computer', 'internet',
    'samsung', 'google', 'facebook', 'whatever', 'freedom', 'hello',
    'charlie', 'donald', 'jordan', 'michael', 'jennifer', 'hunter',
    'harley', 'ranger', 'buster', 'soccer', 'hockey', 'killer', 'george',
    'cheese', 'summer', 'winter', 'spring', 'autumn', 'nothing', 'access',
    'mustang', 'flower', 'lovely', 'starwars', 'pokemon', 'minecraft',
    'fortnite', 'matrix', 'qazwsx', 'zaq12wsx', 'pass1234', 'test123',
    'welcome1', 'letmein1', 'abc12345', '1234abcd', 'aaaa1111',
    'iloveyou1', 'adminadmin', 'password2024', 'password2025',
    'password2026', 'summer2024', 'summer2025', 'summer2026'
  ]);

  // Distinctive weak words. Substring matching uses only words >= 5 chars
  // to keep false positives on random strings reasonably low.
  const COMMON_WORDS = [
    'password', 'passwd', 'admin', 'administrator', 'welcome', 'letmein',
    'secret', 'master', 'dragon', 'monkey', 'football', 'baseball',
    'soccer', 'hockey', 'basketball', 'sunshine', 'princess', 'superman',
    'batman', 'starwars', 'pokemon', 'minecraft', 'fortnite', 'matrix',
    'qwerty', 'login', 'logout', 'guest', 'root', 'changeme', 'computer',
    'internet', 'email', 'account', 'banking', 'secure', 'security',
    'private', 'access', 'system', 'network', 'server', 'database',
    'cloud', 'mobile', 'family', 'friend', 'mother', 'father', 'brother',
    'sister', 'honey', 'sweet', 'angel', 'shadow', 'hunter', 'warrior',
    'ninja', 'pirate', 'wizard', 'magic', 'power', 'super', 'mega',
    'ultra', 'cyber', 'hacker', 'python', 'java', 'linux', 'windows',
    'apple', 'google', 'microsoft', 'amazon', 'facebook', 'instagram',
    'linkedin', 'twitter', 'freedom', 'money', 'diamond', 'silver',
    'summer', 'winter', 'spring', 'autumn', 'holiday', 'vacation',
    'birthday', 'anniversary', 'wedding', 'college', 'school', 'office',
    'manager', 'director', 'company', 'business', 'service', 'support',
    'testing', 'welcome1', 'iloveyou', 'trustno1', 'whatever', 'nothing',
    'charlie', 'donald', 'jordan', 'michael', 'jennifer', 'mustang',
    'harley', 'ranger', 'buster', 'killer', 'cheese', 'flower', 'lovely'
  ];

  const COMMON_NAMES = new Set([
    'john', 'mary', 'james', 'michael', 'robert', 'david', 'william',
    'richard', 'joseph', 'thomas', 'charles', 'christopher', 'daniel',
    'matthew', 'anthony', 'mark', 'donald', 'steven', 'paul', 'andrew',
    'joshua', 'kenneth', 'kevin', 'brian', 'george', 'timothy', 'ronald',
    'edward', 'jason', 'jeffrey', 'ryan', 'jacob', 'gary', 'nicholas',
    'eric', 'jonathan', 'stephen', 'larry', 'justin', 'scott', 'brandon',
    'benjamin', 'samuel', 'gregory', 'alexander', 'patrick', 'frank',
    'raymond', 'jack', 'dennis', 'jerry', 'tyler', 'aaron', 'jose',
    'adam', 'henry', 'nathan', 'douglas', 'zachary', 'peter', 'kyle',
    'walter', 'ethan', 'jeremy', 'harold', 'keith', 'christian', 'roger',
    'noah', 'gerald', 'carl', 'terry', 'sean', 'austin', 'arthur',
    'lawrence', 'jesse', 'dylan', 'bryan', 'joe', 'jordan', 'billy',
    'bruce', 'albert', 'willie', 'gabriel', 'logan', 'alan', 'juan',
    'wayne', 'roy', 'ralph', 'randy', 'eugene', 'vincent', 'russell',
    'elijah', 'louis', 'bobby', 'philip', 'johnny', 'patricia', 'linda',
    'elizabeth', 'barbara', 'susan', 'jessica', 'sarah', 'karen',
    'nancy', 'lisa', 'betty', 'margaret', 'sandra', 'ashley', 'kimberly',
    'emily', 'donna', 'michelle', 'carol', 'amanda', 'melissa',
    'deborah', 'stephanie', 'rebecca', 'sharon', 'laura', 'cynthia',
    'kathleen', 'amy', 'angela', 'shirley', 'anna', 'brenda', 'pamela',
    'emma', 'nicole', 'helen', 'samantha', 'katherine', 'christine',
    'debra', 'rachel', 'carolyn', 'janet', 'catherine', 'maria',
    'heather', 'diane', 'ruth', 'julie', 'olivia', 'joyce', 'virginia',
    'victoria', 'kelly', 'lauren', 'christina', 'joan', 'evelyn',
    'judith', 'megan', 'cheryl', 'andrea', 'hannah', 'martha', 'frances',
    'gloria', 'teresa', 'kathryn', 'sara', 'janice', 'jean', 'alice',
    'madison', 'doris', 'abigail', 'julia', 'judy', 'grace', 'denise',
    'amber', 'marilyn', 'beverly', 'danielle', 'theresa', 'sophia',
    'marie', 'diana', 'brittany', 'natalie', 'isabella', 'charlotte',
    'rose', 'alexis', 'kayla', 'rahul', 'priya', 'amit', 'ananya',
    'arjun', 'kiran', 'neha', 'rohan', 'sanjay', 'vikram', 'himanshu'
  ]);

  const KEYBOARD_ROWS = [
    'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
    'qazwsxedc', 'wsxedcrfv', 'edcrfvtgb', 'rfvtgbyhn', 'tgbyhnujm',
    '1qaz2wsx', '2wsx3edc', '3edc4rfv', '4rfv5tgb', '5tgb6yhn',
    '6yhn7ujm', '7ujm8ik', '8ik9ol', '9ol0p', 'qazwsx', 'zaq12wsx'
  ];

  const SEQUENCE_PATTERNS = [
    /(?:012|123|234|345|456|567|678|789|890)/,
    /(?:987|876|765|654|543|432|321|210|098)/,
    /(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/,
    /(?:zyx|yxw|xwv|wvu|vut|uts|tsr|srq|rqp|qpo|pon|onm|nml|mlk|lkj|kji|jih|ihg|hgf|gfe|fed|edc|dcb|cba)/
  ];

  const LEET_MAP = {
    '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't',
    '@': 'a', '$': 's', '!': 'i', '+': 't', '8': 'b', '9': 'g'
  };

  const RATING_META = {
    'Very Weak': { slug: 'very-weak', color: '#fb7185' },
    'Weak': { slug: 'weak', color: '#fb923c' },
    'Fair': { slug: 'fair', color: '#fbbf24' },
    'Strong': { slug: 'strong', color: '#34d399' },
    'Very Strong': { slug: 'very-strong', color: '#22d3ee' }
  };

  const GPU_GUESSES_PER_SECOND = 100_000_000_000; // 100 billion/s
  // Passphrases are rated against the bundled 512-word pool (exactly 9 bits
  // per random word). This is deliberately conservative for human-made
  // phrases that draw from a larger vocabulary; the analyzer never overstates
  // the strength of generated passphrases. Non-word tokens earn at most the
  // entropy the generator actually adds: 6.5 bits when they contain a digit
  // (two-digit number), 3 bits for a symbol only (8 symbols).
  const PASSPHRASE_POOL = 512;
  const PASSPHRASE_WORD_BITS = Math.log2(PASSPHRASE_POOL); // 9
  const EXTRA_TOKEN_BITS = 6.5;
  const EXTRA_SYMBOL_BITS = 3;
  const EMOJI_RE = /\p{Extended_Pictographic}/u;
  const LOWER_RE = /\p{Ll}/u;
  const UPPER_RE = /\p{Lu}/u;

  /* ------------------------------------------------------------------ *
   * Helpers
   * ------------------------------------------------------------------ */
  function clamp(value, low, high) {
    return Math.min(high, Math.max(low, value));
  }

  function formatNumber(value) {
    if (!Number.isFinite(value)) return '∞';
    if (value >= 100) return Math.round(value).toLocaleString('en-US');
    if (value >= 10) return (Math.round(value * 10) / 10).toLocaleString('en-US');
    return (Math.round(value * 10) / 10).toLocaleString('en-US');
  }

  function normalizeLeet(value) {
    return value.replace(/[013457@$!+89]/g, (char) => LEET_MAP[char] || char);
  }

  function countCodePoints(value) {
    return Array.from(value).length;
  }

  function shannonCharacterEntropy(value) {
    const chars = Array.from(value);
    if (!chars.length) return 0;
    const counts = new Map();
    for (const char of chars) {
      counts.set(char, (counts.get(char) || 0) + 1);
    }
    let perSymbol = 0;
    for (const count of counts.values()) {
      const p = count / chars.length;
      perSymbol -= p * Math.log2(p);
    }
    return perSymbol * chars.length;
  }

  function ratingForScore(score) {
    if (score >= 80) return 'Very Strong';
    if (score >= 60) return 'Strong';
    if (score >= 40) return 'Fair';
    if (score >= 20) return 'Weak';
    return 'Very Weak';
  }

  function formatCrackTime(seconds) {
    if (!Number.isFinite(seconds) || seconds <= 0) return 'Instantly';
    if (seconds < 1) return 'Instantly';
    if (seconds < 60) {
      const value = Math.max(1, Math.round(seconds));
      return value + (value === 1 ? ' second' : ' seconds');
    }
    // formatNumber rounds to at most one decimal; use the same rounding to
    // decide whether the displayed value is exactly 1 for singular units.
    const isOne = (value) => Math.round(value * 10) === 10;
    const withUnit = (value, singular, plural) =>
      formatNumber(value) + ' ' + (isOne(value) ? singular : plural);

    const minutes = seconds / 60;
    if (minutes < 60) return withUnit(minutes, 'minute', 'minutes');
    const hours = minutes / 60;
    if (hours < 24) return withUnit(hours, 'hour', 'hours');
    const days = hours / 24;
    if (days < 365.25) return withUnit(days, 'day', 'days');
    const years = days / 365.25;
    if (years < 1_000) return withUnit(years, 'year', 'years');
    if (years < 1_000_000) return formatNumber(years / 1_000) + ' thousand years';
    if (years < 1_000_000_000) return formatNumber(years / 1_000_000) + ' million years';
    if (years < 1_000_000_000_000) return formatNumber(years / 1_000_000_000) + ' billion years';
    if (years < 1_000_000_000_000_000) return formatNumber(years / 1_000_000_000_000) + ' trillion years';
    return 'Beyond practical limits';
  }

  /* ------------------------------------------------------------------ *
   * Detectors
   * ------------------------------------------------------------------ */
  function detectCharacterClasses(password) {
    const chars = Array.from(password);
    let hasAsciiLower = false;
    let hasAsciiUpper = false;
    let hasDigit = false;
    let hasAsciiSymbol = false;
    let hasSpace = false;
    let hasUnicode = false;
    let hasEmoji = false;

    for (const char of chars) {
      const code = char.codePointAt(0);
      if (code > 126) {
        hasUnicode = true;
        if (EMOJI_RE.test(char)) hasEmoji = true;
      }
      if (char >= 'a' && char <= 'z') hasAsciiLower = true;
      else if (char >= 'A' && char <= 'Z') hasAsciiUpper = true;
      else if (char >= '0' && char <= '9') hasDigit = true;
      else if (char === ' ') hasSpace = true;
      else if (code >= 33 && code <= 126) hasAsciiSymbol = true;
    }

    const hasLower = hasAsciiLower || LOWER_RE.test(password);
    const hasUpper = hasAsciiUpper || UPPER_RE.test(password);
    const hasSymbol = hasAsciiSymbol || hasSpace;

    let poolSize = 0;
    if (hasAsciiLower) poolSize += 26;
    if (hasAsciiUpper) poolSize += 26;
    if (hasDigit) poolSize += 10;
    if (hasAsciiSymbol) poolSize += 32;
    if (hasSpace) poolSize += 1;
    if (hasUnicode) poolSize += 100;

    const classCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;

    return {
      hasLower,
      hasUpper,
      hasDigit,
      hasSymbol,
      hasUnicode,
      hasEmoji,
      hasSpace,
      poolSize,
      classCount
    };
  }

  function detectPassphrase(password) {
    if (!/[ _\-.]/.test(password)) return null;
    const tokens = password.split(/[ _\-.]+/).filter(Boolean);
    if (tokens.length < 3) return null;

    // A word token is pure letters/apostrophes, optionally with one trailing
    // symbol attached (the generator writes "…-Basin!" when only a symbol is
    // appended). Non-word extras earn a conservative allowance that never
    // exceeds what the generator actually adds: 8 symbols = 3 bits, a
    // two-digit number = 6.5 bits, and a number+symbol token is under-counted
    // at 6.5 bits.
    const alphaRe = /^[A-Za-z][A-Za-z']*$/;
    const wordWithSymbolRe = /^[A-Za-z][A-Za-z']*[^A-Za-z0-9']$/;
    let alphaCount = 0;
    let extraBits = 0;
    for (const token of tokens) {
      if (alphaRe.test(token)) {
        alphaCount += 1;
      } else if (wordWithSymbolRe.test(token)) {
        alphaCount += 1;
        extraBits += EXTRA_SYMBOL_BITS;
      } else {
        extraBits += /\d/.test(token) ? EXTRA_TOKEN_BITS : EXTRA_SYMBOL_BITS;
      }
    }

    if (alphaCount < 3) return null;
    if (alphaCount / tokens.length < 0.6) return null;
    if (tokens.join('').length < 12) return null;

    return {
      tokens,
      tokenCount: tokens.length,
      alphaCount,
      extraBits
    };
  }

  function findKeyboardWalk(password) {
    const lower = password.toLowerCase();
    let best = null;
    for (const row of KEYBOARD_ROWS) {
      const variants = [row, row.split('').reverse().join('')];
      for (const variant of variants) {
        for (let start = 0; start <= variant.length - 4; start += 1) {
          for (let end = variant.length; end - start >= 4; end -= 1) {
            const candidate = variant.slice(start, end);
            if (lower.includes(candidate) && (!best || candidate.length > best.length)) {
              best = candidate;
            }
          }
        }
      }
    }
    return best;
  }

  function findSequences(password) {
    const lower = password.toLowerCase();
    const matches = [];
    const seen = new Set();
    for (const pattern of SEQUENCE_PATTERNS) {
      const match = lower.match(pattern);
      if (match && !seen.has(match[0])) {
        seen.add(match[0]);
        matches.push(match[0]);
      }
    }
    return matches.slice(0, 3);
  }

  function findRepeats(password) {
    const chars = Array.from(password);
    let runLength = 1;
    let bestRun = null;
    for (let index = 1; index < chars.length; index += 1) {
      if (chars[index].toLowerCase() === chars[index - 1].toLowerCase()) {
        runLength += 1;
        if (runLength >= 3) {
          bestRun = {
            text: chars.slice(index - runLength + 1, index + 1).join(''),
            count: runLength
          };
        }
      } else {
        runLength = 1;
      }
    }

    let block = null;
    const blockMatch = password.match(/(.{2,4})\1{2,}/u);
    if (blockMatch) block = blockMatch[0];

    return { run: bestRun, block };
  }

  function findCommonWord(lower, normalized) {
    for (const word of COMMON_WORDS) {
      if (word.length >= 5 && (lower.includes(word) || normalized.includes(word))) {
        return word;
      }
    }
    return null;
  }

  function findCommonName(lower, normalized) {
    for (const name of COMMON_NAMES) {
      if (name.length >= 5) {
        if (lower.includes(name) || normalized.includes(name)) return name;
      } else if (lower === name || normalized === name) {
        return name;
      }
    }
    return null;
  }

  function findYear(password) {
    const match = password.match(/(?:19|20)\d{2}/);
    return match ? match[0] : null;
  }

  /* ------------------------------------------------------------------ *
   * Main analysis
   * ------------------------------------------------------------------ */
  function analyzePassword(password, options) {
    const pw = typeof password === 'string' ? password : '';
    const opts = options || {};
    const breach = opts.breach || { status: 'not_checked', count: 0 };
    const length = countCodePoints(pw);
    const trimmed = pw.trim();
    const whitespaceOnly = pw.length > 0 && trimmed.length === 0;
    const leadingTrailingSpace = pw.length > 0 && trimmed.length !== pw.length;
    const empty = length === 0;

    if (empty) {
      return {
        empty: true,
        valid: false,
        whitespaceOnly: false,
        length: 0,
        lengthTier: '<8',
        uniqueChars: 0,
        entropy: 0,
        characterEntropy: 0,
        score: 0,
        rating: { label: 'Awaiting input', slug: 'empty', color: '#7f93ab' },
        crackTime: { seconds: 0, label: '—', benchmark: GPU_GUESSES_PER_SECOND },
        poolSize: 0,
        classes: {
          hasLower: false, hasUpper: false, hasDigit: false, hasSymbol: false,
          hasUnicode: false, hasEmoji: false, hasSpace: false,
          poolSize: 0, classCount: 0
        },
        passphrase: null,
        warnings: [],
        checklist: [],
        passedChecks: 0,
        totalChecks: 0,
        tip: 'Tip: length beats complexity. A 16-character passphrase is often stronger — and easier to remember — than a short jumble of symbols.',
        breachStatus: breach.status,
        breachCount: breach.count || 0
      };
    }

    const lower = pw.toLowerCase();
    const normalized = normalizeLeet(lower);
    const classes = detectCharacterClasses(pw);
    const uniqueChars = new Set(Array.from(pw)).size;
    const passphrase = detectPassphrase(pw);
    const commonPassword = COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(normalized);
    const commonWord = commonPassword ? null : findCommonWord(lower, normalized);
    const commonName = findCommonName(lower, normalized);
    const year = findYear(pw);
    const keyboardWalk = findKeyboardWalk(pw);
    const sequences = findSequences(pw);
    const repeats = findRepeats(pw);
    const allSame = uniqueChars === 1 && length >= 3;
    // Passphrases naturally reuse letters across words, so raw character
    // variety is not a meaningful weakness signal for them.
    const lowVariety = !passphrase && length >= 8 && uniqueChars / length <= 0.4;

    const warnings = [];
    let entropyPenalty = 0;
    let scoreCap = 100;

    if (commonPassword) {
      warnings.push({
        severity: 'high',
        title: 'Common password',
        detail: 'This exact password (or a common character substitution) appears on widely used password lists. It would be guessed almost immediately.'
      });
      scoreCap = Math.min(scoreCap, 5);
    }

    if (commonWord) {
      warnings.push({
        severity: 'high',
        title: 'Dictionary word detected: "' + commonWord + '"',
        detail: 'Dictionary attacks try common words and mutated versions first. Avoid words that appear in a dictionary, even with symbols swapped in.'
      });
      entropyPenalty += 22;
      scoreCap = Math.min(scoreCap, 60);
    }

    if (commonName) {
      warnings.push({
        severity: 'medium',
        title: 'Common name detected: "' + commonName + '"',
        detail: 'Names and usernames are easy to research or guess. Personal details should never be part of a password.'
      });
      entropyPenalty += 14;
      scoreCap = Math.min(scoreCap, 75);
    }

    if (year) {
      warnings.push({
        severity: 'medium',
        title: 'Likely year detected: "' + year + '"',
        detail: 'Attackers try recent years first. Passwords ending in a birth year or the current year are dramatically weaker than they look.'
      });
      entropyPenalty += 8;
      scoreCap = Math.min(scoreCap, 85);
    }

    if (keyboardWalk) {
      warnings.push({
        severity: 'high',
        title: 'Keyboard walk detected: "' + keyboardWalk + '"',
        detail: 'Adjacent-key patterns such as qwerty, asdfgh, or 1qaz2wsx are standard entries in cracking wordlists.'
      });
      entropyPenalty += 20;
      scoreCap = Math.min(scoreCap, 35);
    }

    if (sequences.length) {
      warnings.push({
        severity: sequences.length > 1 ? 'high' : 'medium',
        title: 'Sequential pattern detected: "' + sequences.join('", "') + '"',
        detail: 'Avoid sequential numbers and letters like 123, 987, abc, or cba. Attackers enumerate these first.'
      });
      entropyPenalty += 9 * sequences.length;
      scoreCap = Math.min(scoreCap, sequences.length > 1 ? 45 : 65);
    }

    if (repeats.run) {
      warnings.push({
        severity: 'high',
        title: 'Repeated characters detected: "' + repeats.run.text + '"',
        detail: 'Long runs such as aaaa or 1111 collapse the search space. Repeated characters add length but very little strength.'
      });
      entropyPenalty += 15;
      scoreCap = Math.min(scoreCap, 25);
    }

    if (repeats.block) {
      warnings.push({
        severity: 'high',
        title: 'Repeated block detected: "' + repeats.block + '"',
        detail: 'A repeating block such as abcabcabc is highly predictable. Use a random generator instead of repeating patterns.'
      });
      entropyPenalty += 15;
      scoreCap = Math.min(scoreCap, 25);
    }

    if (allSame) {
      warnings.push({
        severity: 'high',
        title: 'Only one unique character',
        detail: 'A password made of one repeated character has almost no entropy, no matter how long it is.'
      });
      scoreCap = Math.min(scoreCap, 5);
    } else if (lowVariety) {
      warnings.push({
        severity: 'medium',
        title: 'Low character variety',
        detail: 'Only ' + uniqueChars + ' unique characters in ' + length + ' positions. Mix in more distinct characters or use a generated secret.'
      });
      entropyPenalty += 10;
      scoreCap = Math.min(scoreCap, 45);
    }

    if (leadingTrailingSpace) {
      warnings.push({
        severity: 'info',
        title: 'Leading or trailing whitespace',
        detail: 'Spaces add entropy, but leading or trailing spaces are easy to lose when a password is copied or retyped. Make sure your password manager stores it exactly.'
      });
    }

    if (passphrase) {
      warnings.push({
        severity: 'info',
        title: 'Passphrase detected · ' + passphrase.tokenCount + ' tokens',
        detail: 'Passphrases are rated against the bundled 512-word pool (9 bits per word). Randomly generated words are far stronger than a sentence you compose yourself.'
      });
    }

    if (classes.hasUnicode) {
      warnings.push({
        severity: 'info',
        title: 'Unicode characters detected',
        detail: 'Non-ASCII characters expand the search space. Make sure the account and every device you use support the same Unicode input.'
      });
    }

    if (whitespaceOnly) {
      warnings.length = 0;
      warnings.push({
        severity: 'high',
        title: 'Whitespace only',
        detail: 'A password made only of spaces or tabs is treated as empty by many systems and provides no meaningful protection.'
      });
    }

    // Base entropy: a conservative Diceware-style estimate for passphrases
    // (alpha tokens × 9 bits plus conservative bits for number/symbol
    // tokens), otherwise log2(character pool) * length. This is the practical
    // search-space estimate commonly reported as entropy by password meters.
    let baseEntropy;
    if (passphrase) {
      baseEntropy = passphrase.alphaCount * PASSPHRASE_WORD_BITS + passphrase.extraBits;
    } else {
      baseEntropy = length * Math.log2(Math.max(classes.poolSize, 1));
    }

    let entropy = Math.max(0, baseEntropy - entropyPenalty);
    if (commonPassword) entropy = Math.min(entropy, 8);
    if (whitespaceOnly) entropy = 0;

    let score = Math.round((entropy / 80) * 100);
    score = Math.min(score, scoreCap);

    if (length < 8) score = Math.min(score, 19);
    else if (length < 12) score = Math.min(score, 55);
    else if (length < 16) score = Math.min(score, 84);

    if (breach.status === 'pwned') {
      score = Math.min(score, 12);
      if (!warnings.some((warning) => warning.title === 'Found in a data breach')) {
        warnings.unshift({
          severity: 'high',
          title: 'Found in a data breach',
          detail: 'This password appears in known breach data' + (breach.count ? ' (' + Number(breach.count).toLocaleString('en-US') + ' exposures)' : '') + '. Stop using it immediately and change it everywhere it was reused.'
        });
      }
    }

    if (whitespaceOnly) score = 0;
    score = clamp(Math.round(score), 0, 100);

    const ratingLabel = ratingForScore(score);
    const ratingMeta = RATING_META[ratingLabel];
    const effectiveEntropy = Math.round(Math.max(0, entropy) * 10) / 10;
    const guesses = effectiveEntropy > 0 ? Math.pow(2, effectiveEntropy - 1) : 0.5;
    let seconds = guesses / GPU_GUESSES_PER_SECOND;
    if (!Number.isFinite(seconds)) seconds = Infinity;

    let crackLabel;
    if (whitespaceOnly) crackLabel = '—';
    else if (breach.status === 'pwned') crackLabel = 'Already exposed';
    else if (!Number.isFinite(guesses)) crackLabel = 'Beyond practical limits';
    else crackLabel = formatCrackTime(seconds);

    const lengthTier = length < 8 ? '<8' : length < 12 ? '8–11' : length < 16 ? '12–15' : '16+';

    /* Checklist */
    const checklist = [];
    let lengthStatus;
    let lengthDetail;
    if (length < 8) {
      lengthStatus = 'fail';
      lengthDetail = 'Too short. Use at least 12 characters; 16+ for critical accounts.';
    } else if (length < 12) {
      lengthStatus = 'warn';
      lengthDetail = 'Okay, but 12+ is recommended. Length is the biggest lever you control.';
    } else if (length < 16) {
      lengthStatus = 'pass';
      lengthDetail = 'Good length. 16+ is stronger for email, banking, and work accounts.';
    } else {
      lengthStatus = 'pass';
      lengthDetail = 'Excellent length. Long secrets resist brute force far better than short, complex ones.';
    }
    checklist.push({
      id: 'length',
      title: 'At least 12 characters',
      detail: lengthDetail,
      status: lengthStatus
    });

    checklist.push({
      id: 'lower',
      title: 'Lowercase letter',
      detail: classes.hasLower ? 'Lowercase letters are present.' : 'Add a lowercase letter (a–z).',
      status: classes.hasLower ? 'pass' : 'fail'
    });
    checklist.push({
      id: 'upper',
      title: 'Uppercase letter',
      detail: classes.hasUpper ? 'Uppercase letters are present.' : 'Add an uppercase letter (A–Z).',
      status: classes.hasUpper ? 'pass' : 'fail'
    });
    checklist.push({
      id: 'digit',
      title: 'Number',
      detail: classes.hasDigit ? 'Numbers are present.' : 'Add a number (0–9).',
      status: classes.hasDigit ? 'pass' : 'fail'
    });
    const symbolOk = classes.hasSymbol && !whitespaceOnly;
    checklist.push({
      id: 'symbol',
      title: 'Special symbol',
      detail: whitespaceOnly
        ? 'Whitespace alone does not count as a special symbol.'
        : classes.hasSymbol
          ? (classes.hasSpace && !classes.hasUnicode
              ? 'A space is present; punctuation adds even more search space.'
              : 'Symbols are present.')
          : 'Add a symbol such as ! @ # $ or %.',
      status: symbolOk ? 'pass' : 'fail'
    });

    const personalFindings = [];
    if (commonWord) personalFindings.push('common word "' + commonWord + '"');
    if (commonName) personalFindings.push('common name "' + commonName + '"');
    if (year) personalFindings.push('year "' + year + '"');
    checklist.push({
      id: 'dictionary',
      title: 'No common words or personal data',
      detail: commonPassword
        ? 'This is a known common password.'
        : personalFindings.length
          ? 'Found ' + personalFindings.join(', ') + '.'
          : 'No dictionary words, common names, or years detected.',
      status: commonPassword ? 'fail' : personalFindings.length ? 'warn' : 'pass'
    });

    const patternFindings = [];
    if (keyboardWalk) patternFindings.push('keyboard walk "' + keyboardWalk + '"');
    if (sequences.length) patternFindings.push('sequence "' + sequences[0] + '"');
    if (repeats.run) patternFindings.push('repeat "' + repeats.run.text + '"');
    if (repeats.block) patternFindings.push('repeated block');
    if (lowVariety) patternFindings.push('low variety');
    checklist.push({
      id: 'patterns',
      title: 'No sequences, repeats, or keyboard walks',
      detail: patternFindings.length
        ? 'Detected ' + patternFindings.join(', ') + '.'
        : 'No sequential, repeated, or keyboard patterns detected.',
      status: patternFindings.length ? 'warn' : 'pass'
    });

    let breachStatus = 'pending';
    let breachDetail = 'Breach check not run yet.';
    if (breach.status === 'clean') {
      breachStatus = 'pass';
      breachDetail = 'Not found in the Pwned Passwords corpus. Keep it unique and stored safely.';
    } else if (breach.status === 'pwned') {
      breachStatus = 'fail';
      breachDetail = 'Found in known breach data' + (breach.count ? ' (' + Number(breach.count).toLocaleString('en-US') + ' times)' : '') + '. Replace it now.';
    } else if (breach.status === 'checking') {
      breachStatus = 'pending';
      breachDetail = 'Checking the Pwned Passwords range API…';
    } else if (breach.status === 'error' || breach.status === 'unavailable') {
      breachStatus = 'warn';
      breachDetail = 'Breach service unavailable. Local analysis still works; try again later.';
    } else if (breach.status === 'unknown') {
      breachStatus = 'warn';
      breachDetail = 'Breach status unknown. Try the check again.';
    }
    checklist.push({
      id: 'breach',
      title: 'Not found in known breaches',
      detail: breachDetail,
      status: breachStatus
    });

    const passedChecks = checklist.filter((item) => item.status === 'pass').length;

    if (!warnings.length) {
      warnings.push({
        severity: 'good',
        title: 'No weak patterns detected',
        detail: 'No common words, sequences, repeats, keyboard walks, or obvious personal data were found. Verify the breach result and store it in a password manager.'
      });
    }

    let tip = 'Tip: length beats complexity. A 16-character passphrase is often stronger — and easier to remember — than a short jumble of symbols.';
    if (commonPassword || breach.status === 'pwned') {
      tip = 'Tip: if this password protects a real account, change it now and never reuse it. A password manager makes unique replacements practical.';
    } else if (length < 12) {
      tip = 'Tip: add length before adding complexity. Even two extra random characters can multiply the search space dramatically.';
    } else if (passphrase) {
      tip = 'Tip: this looks like a passphrase. Randomly generated words are much stronger than a sentence you composed yourself.';
    } else if (score >= 80) {
      tip = 'Tip: excellent secret. Store it in a password manager, enable MFA, and never reuse it on another account.';
    } else if (!classes.hasSymbol || !classes.hasDigit) {
      tip = 'Tip: mix in another character class, or generate a longer random secret for the strongest result.';
    }

    return {
      empty: false,
      valid: !whitespaceOnly,
      whitespaceOnly,
      leadingTrailingSpace,
      length,
      lengthTier,
      uniqueChars,
      entropy: effectiveEntropy,
      characterEntropy: Math.round(shannonCharacterEntropy(pw) * 10) / 10,
      score,
      rating: { label: ratingLabel, slug: ratingMeta.slug, color: ratingMeta.color },
      crackTime: {
        seconds,
        label: crackLabel,
        benchmark: GPU_GUESSES_PER_SECOND
      },
      poolSize: classes.poolSize,
      classes,
      passphrase: passphrase
        ? { tokenCount: passphrase.tokenCount, alphaCount: passphrase.alphaCount }
        : null,
      warnings,
      checklist,
      passedChecks,
      totalChecks: checklist.length,
      tip,
      breachStatus: breach.status,
      breachCount: breach.count || 0
    };
  }

  PG.core = {
    analyzePassword,
    ratingForScore,
    formatCrackTime,
    GPU_GUESSES_PER_SECOND,
    RATING_META,
    // Exported for tests and for the generator's entropy preview.
    shannonCharacterEntropy,
    normalizeLeet
  };
})();
