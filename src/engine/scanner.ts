/**
 * PhishVault deterministic analysis engine.
 * Pure functions, no network access, no randomness: same input => same report.
 */

export type Severity = 'Safe' | 'Caution' | 'High Risk' | 'Critical';
export type FlagLevel = 'info' | 'warn' | 'danger';

export interface Flag {
  id: string;
  title: string;
  detail: string;
  weight: number;
  level: FlagLevel;
}

export interface Report {
  kind: 'url' | 'message';
  input: string;
  score: number;
  severity: Severity;
  flags: Flag[];
  checklist: string[];
  generatedAt: string;
}

export interface MessageInput {
  body: string;
  sender?: string;
}

/* ------------------------------ data ------------------------------ */

export const BRANDS: Record<string, string[]> = {
  paypal: ['paypal.com'],
  google: ['google.com', 'gmail.com'],
  microsoft: ['microsoft.com', 'outlook.com', 'live.com', 'office.com'],
  apple: ['apple.com', 'icloud.com'],
  amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk'],
  facebook: ['facebook.com', 'fb.com'],
  instagram: ['instagram.com'],
  netflix: ['netflix.com'],
  github: ['github.com'],
  linkedin: ['linkedin.com'],
  dropbox: ['dropbox.com'],
  whatsapp: ['whatsapp.com'],
  paytm: ['paytm.com'],
  phonepe: ['phonepe.com'],
  hdfcbank: ['hdfcbank.com'],
  icicibank: ['icicibank.com'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi'],
  chase: ['chase.com'],
  wellsfargo: ['wellsfargo.com'],
  bankofamerica: ['bankofamerica.com'],
  coinbase: ['coinbase.com'],
  binance: ['binance.com'],
  fedex: ['fedex.com'],
  dhl: ['dhl.com'],
};

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'country',
  'work', 'support', 'loan', 'men', 'icu', 'rest', 'cam', 'monster', 'buzz', 'cyou',
]);

export const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy',
  'ow.ly', 'buff.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 's.id',
]);

const MULTI_PART_SLD = new Set(['co', 'com', 'org', 'net', 'gov', 'ac', 'edu']);

/** Cyrillic / Greek (and a few other) lookalikes mapped to ASCII. */
const CONFUSABLES: Record<string, string> = {
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ј: 'j', ѕ: 's',
  һ: 'h', ԁ: 'd', ԛ: 'q', ԝ: 'w', ӏ: 'l', к: 'k', м: 'm', н: 'h', т: 't', в: 'b',
  α: 'a', ο: 'o', ρ: 'p', ν: 'v', ι: 'i', κ: 'k', τ: 't', υ: 'u', χ: 'x', ε: 'e',
  ɑ: 'a', ɡ: 'g', ɩ: 'i', ո: 'n', ս: 'u', օ: 'o', ⅼ: 'l', ǀ: 'l',
};

const LEET: Record<string, string> = { '0': 'o', '1': 'l', '3': 'e', '5': 's', '$': 's' };

const URL_LURE_WORDS = [
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'password', 'wallet',
  'billing', 'confirm', 'suspend', 'unlock', 'recover', 'kyc', 'refund', 'invoice',
];

/* --------------------------- string utilities --------------------------- */

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
    }
    prev = cur;
  }
  return prev[b.length];
}

/** RFC 3492 Punycode decoder (label without the xn-- prefix). */
export function punycodeDecode(input: string): string {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  const out: number[] = [];
  let n = 128, i = 0, bias = 72;
  let basic = input.lastIndexOf('-');
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) out.push(input.charCodeAt(j));
  const adapt = (delta: number, num: number, first: boolean) => {
    let k = 0;
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / num);
    for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
    return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
  };
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length; ) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      if (idx >= input.length) throw new Error('bad punycode');
      const c = input.charCodeAt(idx++);
      const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
      if (digit >= base) throw new Error('bad punycode');
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const len = out.length + 1;
    bias = adapt(i - oldi, len, oldi === 0);
    n += Math.floor(i / len);
    i %= len;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

export function decodeHostname(host: string): string {
  return host
    .split('.')
    .map((l) => {
      if (l.startsWith('xn--')) {
        try { return punycodeDecode(l.slice(4)); } catch { return l; }
      }
      return l;
    })
    .join('.');
}

export function skeleton(s: string): string {
  return [...s.toLowerCase()].map((c) => CONFUSABLES[c] ?? c).join('');
}

function deLeet(s: string): string {
  return [...s].map((c) => LEET[c] ?? c).join('').replace(/rn/g, 'm').replace(/vv/g, 'w');
}

export function registrableDomain(host: string): { label: string; domain: string; tld: string } {
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return { label: parts[0] ?? '', domain: host, tld: '' };
  const tld = parts[parts.length - 1];
  const sld = parts[parts.length - 2];
  if (parts.length >= 3 && tld.length === 2 && MULTI_PART_SLD.has(sld)) {
    return { label: parts[parts.length - 3], domain: parts.slice(-3).join('.'), tld: `${sld}.${tld}` };
  }
  return { label: sld, domain: `${sld}.${tld}`, tld };
}

/* ------------------------------ scoring ------------------------------ */

export function severityFor(score: number): Severity {
  if (score < 15) return 'Safe';
  if (score < 40) return 'Caution';
  if (score < 70) return 'High Risk';
  return 'Critical';
}

const clamp = (n: number) => Math.max(0, Math.min(100, Math.round(n)));

function mk(id: string, title: string, detail: string, weight: number): Flag {
  const level: FlagLevel = weight >= 30 ? 'danger' : weight >= 12 ? 'warn' : 'info';
  return { id, title, detail, weight, level };
}

function isOfficialBrandDomain(domain: string): boolean {
  return Object.values(BRANDS).some((ds) => ds.includes(domain));
}

function isIPv4(h: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || /^0x[0-9a-f]+$/i.test(h) || /^\d{8,10}$/.test(h);
}

/* ------------------------------ URL scan ------------------------------ */

interface UrlFindings { flags: Flag[]; host: string | null }

function analyzeUrlInternal(raw: string): UrlFindings {
  const flags: Flag[] = [];
  const trimmed = raw.trim();
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`);
  } catch {
    return { flags: [mk('unparseable', 'Malformed URL', 'The input could not be parsed as a URL.', 20)], host: null };
  }
  const host = u.hostname.toLowerCase();
  const unicodeHost = decodeHostname(host);

  if (u.protocol === 'http:') flags.push(mk('no-https', 'Unencrypted HTTP', 'The link does not use HTTPS; data can be intercepted or altered.', 10));
  if (u.protocol === 'javascript:' || u.protocol === 'data:') flags.push(mk('bad-scheme', 'Dangerous scheme', `Scheme "${u.protocol}" can execute code.`, 60));
  if (u.username || trimmed.includes('@')) {
    flags.push(mk('at-sign', 'Credentials / "@" in URL', 'Text before "@" is ignored by browsers and often used to disguise the real destination.', 35));
  }
  if (isIPv4(host) || host.startsWith('[')) {
    flags.push(mk('ip-literal', 'IP address instead of domain', 'Legitimate services rarely ask you to log in via a raw IP.', 30));
  }

  const hasIDN = host.split('.').some((l) => l.startsWith('xn--'));
  const nonAscii = /[^\x00-\x7f]/.test(unicodeHost);
  const { label, domain, tld } = registrableDomain(unicodeHost);
  const asciiDomain = registrableDomain(host).domain;

  if (hasIDN || nonAscii) {
    flags.push(mk('idn', 'Internationalized (Punycode) domain', `Host decodes to "${unicodeHost}". IDN domains can hide lookalike characters.`, 15));
    const sk = skeleton(unicodeHost);
    const skInfo = registrableDomain(sk);
    const lookalike = sk !== unicodeHost.toLowerCase();
    if (lookalike) {
      const mixed = [...label].some((c) => CONFUSABLES[c]) && [...label].some((c) => /[a-z]/.test(c));
      const target = Object.entries(BRANDS).find(([, ds]) => ds.includes(skInfo.domain));
      if (target) {
        flags.push(mk('homoglyph-brand', `Homoglyph spoof of ${target[1][0]}`, `"${unicodeHost}" uses Cyrillic/Greek lookalike characters and resolves visually to ${skInfo.domain}.`, 70));
      } else {
        flags.push(mk('homoglyph', 'Lookalike characters in domain', `Characters such as Cyrillic/Greek letters mimic Latin ones ("${unicodeHost}" → "${sk}").`, 40));
      }
      if (mixed) flags.push(mk('mixed-script', 'Mixed scripts in one label', 'Latin and non-Latin letters are mixed inside a single domain label.', 20));
    }
  }

  // Typosquatting / brand abuse (use skeleton so homoglyphs also get compared)
  const cmpHost = skeleton(unicodeHost);
  const cmp = registrableDomain(cmpHost);
  const official = isOfficialBrandDomain(asciiDomain) || isOfficialBrandDomain(cmp.domain);
  if (!official && !isIPv4(host)) {
    const cands = [cmp.label, deLeet(cmp.label)];
    let best: { brand: string; dist: number } | null = null;
    for (const brand of Object.keys(BRANDS)) {
      for (const c of cands) {
        if (c === brand && cmp.domain !== BRANDS[brand][0] && !BRANDS[brand].includes(cmp.domain)) {
          // exact brand label on another TLD (or leet-equivalent)
          const d = c === cmp.label ? 0 : 1;
          if (!best || d < best.dist) best = { brand, dist: d };
          continue;
        }
        if (brand.length >= 5 || c.length >= 5) {
          const d = levenshtein(c, brand);
          const limit = brand.length >= 8 ? 2 : 1;
          if (d >= 1 && d <= limit && (!best || d < best.dist)) best = { brand, dist: d };
        }
      }
    }
    if (best) {
      flags.push(mk('typosquat', `Typosquatting of "${best.brand}"`,
        best.dist === 0
          ? `Domain "${domain}" reuses the brand name "${best.brand}" on an unofficial domain (${BRANDS[best.brand][0]} is the real one).`
          : `"${cmp.label}" is within edit distance ${best.dist} of "${best.brand}" (official: ${BRANDS[best.brand][0]}).`,
        best.dist === 0 ? 45 : 50));
    } else {
      // brand embedded in label or subdomains: paypal-secure.com, paypal.evil.com
      const labels = cmpHost.split('.');
      const hit = Object.keys(BRANDS).find((b) => labels.some((l) => l.includes(b)));
      if (hit) flags.push(mk('brand-embedded', `Brand name "${hit}" on unrelated domain`, `The real site for ${hit} is ${BRANDS[hit][0]}, but this link points to ${domain}.`, 40));
    }
  }

  if (SUSPICIOUS_TLDS.has(tld)) flags.push(mk('bad-tld', `Suspicious TLD ".${tld}"`, 'This top-level domain is heavily abused for throwaway phishing sites.', 18));

  const subCount = Math.max(0, unicodeHost.split('.').length - registrableDomain(unicodeHost).domain.split('.').length);
  if (subCount >= 3) flags.push(mk('subdomains', 'Excessive subdomains', `${subCount} subdomain levels; attackers pad them to push the real domain out of view.`, 20));
  else if (subCount === 2) flags.push(mk('subdomains-2', 'Multiple subdomains', 'Two subdomain levels; check the real registrable domain at the end.', 6));

  if ((host.match(/-/g) ?? []).length >= 3) flags.push(mk('hyphens', 'Many hyphens in host', 'Hyphen-stuffed domains are typical of throwaway phishing hosts.', 10));
  if (SHORTENERS.has(domain)) flags.push(mk('shortener', 'URL shortener', 'The final destination is hidden behind a shortening service.', 22));
  if (u.port && !['80', '443'].includes(u.port)) flags.push(mk('port', `Unusual port :${u.port}`, 'Non-standard ports are uncommon for legitimate login pages.', 10));

  const pathLower = decodeURIComponentSafe(u.pathname + u.search).toLowerCase();
  const lures = URL_LURE_WORDS.filter((w) => pathLower.includes(w) || unicodeHost.includes(w));
  if (lures.length) {
    flags.push(mk('lure-keywords', 'Credential / urgency keywords', `Found: ${lures.slice(0, 5).join(', ')}.`, Math.min(24, 8 + lures.length * 5)));
  }
  if (/(%2f|%40|%3a){2,}/i.test(u.href) || u.href.length > 150) flags.push(mk('long-obfuscated', 'Long or obfuscated URL', 'Very long or heavily encoded URLs often hide the true target.', 8));

  return { flags, host };
}

function decodeURIComponentSafe(s: string): string {
  try { return decodeURIComponent(s); } catch { return s; }
}

function urlChecklist(flags: Flag[], severity: Severity): string[] {
  const ids = new Set(flags.map((f) => f.id));
  const list: string[] = [];
  if (severity === 'Safe') {
    list.push('No strong indicators found, but still type sensitive sites by hand or use a bookmark.');
    list.push('Check for the padlock and confirm the domain spelling before signing in.');
    return list;
  }
  list.push('Do NOT enter passwords, OTPs, card numbers or personal data on this page.');
  if (ids.has('homoglyph-brand') || ids.has('homoglyph') || ids.has('idn')) list.push('Copy the link into a text editor and view it as punycode (xn--…); do not trust how it looks.');
  if (ids.has('typosquat') || ids.has('brand-embedded')) list.push('Open the real site by typing its address yourself or using a saved bookmark.');
  if (ids.has('shortener')) list.push('Expand the short link in a URL preview/unshortener tool before opening.');
  if (ids.has('ip-literal') || ids.has('at-sign')) list.push('Never follow links that contain "@" or raw IP addresses for logins.');
  list.push('If you already entered credentials: change that password now and enable 2FA.');
  list.push('Report the link to the impersonated brand and your national cyber-crime portal (e.g. cybercrime.gov.in / reportfraud.ftc.gov).');
  if (severity === 'Critical') list.push('Warn the person who sent it; it is likely part of a wider campaign.');
  return list;
}

export function analyzeUrl(raw: string, now: Date = new Date()): Report {
  const { flags } = analyzeUrlInternal(raw);
  const score = clamp(flags.reduce((s, f) => s + f.weight, 0));
  const severity = severityFor(score);
  return {
    kind: 'url', input: raw.trim(), score, severity,
    flags: flags.sort((a, b) => b.weight - a.weight),
    checklist: urlChecklist(flags, severity),
    generatedAt: now.toISOString(),
  };
}

/* --------------------------- message analysis --------------------------- */

interface Rule { id: string; title: string; weight: number; re: RegExp; detail: string }

const MESSAGE_RULES: Rule[] = [
  { id: 'urgency', title: 'Urgency / pressure language', weight: 14, re: /\b(urgent(ly)?|immediately|right now|within \d+ ?(hours?|hrs?|minutes?|mins?)|asap|last (chance|warning)|final notice|act now|expires? (today|soon)|today only)\b/i, detail: 'Scammers rush victims so they skip verification.' },
  { id: 'fear', title: 'Fear / threat language', weight: 16, re: /\b(suspend(ed)?|blocked|deactivat(ed|ion)|terminated|legal action|arrest|police|penalty|frozen|locked|unauthori[sz]ed|compromised|fine of)\b/i, detail: 'Threats of account loss or legal trouble are classic pressure tactics.' },
  { id: 'otp', title: 'Requests OTP / PIN / password', weight: 34, re: /\b(share|send|provide|enter|tell|confirm|reply with)\b[^.\n]{0,40}\b(otp|one[- ]time (password|code)|pin|cvv|password|passcode|card number|seed phrase|recovery phrase)\b|\b(otp|pin|cvv)\b[^.\n]{0,20}\b(is|:)\s*\d{3,8}\b/i, detail: 'No legitimate bank or service will ever ask you to share these.' },
  { id: 'remote-access', title: 'Remote-access app lure', weight: 40, re: /\b(anydesk|team ?viewer|quick ?support|ammyy|rustdesk|ultraviewer|aweray|screen ?shar(e|ing))\b/i, detail: 'Installing remote-access tools gives scammers full control of your device and bank apps.' },
  { id: 'upi-collect', title: 'UPI collect / "enter PIN to receive" trick', weight: 40, re: /\b(collect request|upi (collect|request)|approve (the )?(request|collect)|enter (your )?(upi )?pin to (receive|get|claim)|(receive|get|claim)[^.\n]{0,30}(refund|cashback|prize|money)[^.\n]{0,40}\bpin\b|accept (the )?payment request)\b/i, detail: 'Receiving money never needs a PIN. Entering a PIN always SENDS money.' },
  { id: 'payment-ask', title: 'Unsolicited payment demand', weight: 20, re: /\b(pay|transfer|deposit|send)\b[^.\n]{0,40}(\$|₹|rs\.?|inr|usd|eur|£|€|bitcoin|btc|usdt|gift ?cards?|crypto)|\b(gift ?cards?|bitcoin|usdt|western union|wire transfer)\b/i, detail: 'Untraceable or irreversible payment methods are favoured by fraudsters.' },
  { id: 'prize', title: 'Prize / refund / lottery bait', weight: 18, re: /\b(you (have )?won|winner|lottery|prize|claim your|free (gift|iphone)|cashback|refund (is )?(pending|waiting|due)|inheritance)\b/i, detail: 'Unexpected rewards are bait for fees or credentials.' },
  { id: 'kyc', title: 'KYC / account verification lure', weight: 18, re: /\b(kyc|verify your (account|identity)|re-?activate|update your (details|account|information|billing)|confirm your (identity|account))\b/i, detail: 'Banks do not demand KYC updates through links in messages.' },
  { id: 'invoice', title: 'Invoice / payroll / HR pretext', weight: 12, re: /\b(invoice|payroll|salary|direct deposit|hr (department|portal)|bonus|purchase order|overdue (payment|invoice)|wire details|bank details (changed|updated))\b/i, detail: 'Business-email-compromise attacks impersonate HR and finance.' },
  { id: 'attachment', title: 'Risky attachment mention', weight: 15, re: /\b[\w-]+\.(exe|scr|js|vbs|iso|apk|bat|docm|xlsm|html?)\b|\benable (macros|content)\b/i, detail: 'Executable or macro-enabled files are common malware carriers.' },
  { id: 'secrecy', title: 'Secrecy request', weight: 14, re: /\b(don'?t tell|do not (tell|share|inform)|keep (this|it) (confidential|secret)|between us|do not call)\b/i, detail: 'Isolation prevents victims from getting a second opinion.' },
];

const URL_IN_TEXT = /\b(?:https?:\/\/|www\.)[^\s<>"')]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|in|co|info|xyz|top|click|zip|tk|ml|ga|cf|gq|ly|gl|rs|id|cc|me|app)(?:\/[^\s<>"')]*)?/gi;
const EMAIL_RE = /[\w.+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i;

export function extractUrls(text: string): string[] {
  const cleaned = text.replace(/[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi, ' ');
  const found = cleaned.match(URL_IN_TEXT) ?? [];
  return [...new Set(found.map((s) => s.replace(/[.,;!?]+$/, '')))];
}

function senderFindings(sender: string, body: string): Flag[] {
  const flags: Flag[] = [];
  const m = sender.match(EMAIL_RE);
  if (!m) {
    if (sender.trim()) flags.push(mk('sender-format', 'Unrecognized sender format', 'Sender is not a valid email address.', 6));
    return flags;
  }
  const domain = m[1].toLowerCase();
  const reg = registrableDomain(decodeHostname(domain));
  const urlFindings = analyzeUrlInternal(domain).flags.filter((f) => ['homoglyph-brand', 'homoglyph', 'typosquat', 'brand-embedded', 'bad-tld'].includes(f.id));
  for (const f of urlFindings) flags.push({ ...f, id: `sender-${f.id}`, title: `Sender domain: ${f.title}`, weight: Math.round(f.weight * 0.9) });

  // claimed brand vs. sender domain mismatch
  const text = `${body} ${sender}`.toLowerCase();
  const claimed = Object.keys(BRANDS).find((b) => new RegExp(`\\b${b}\\b`, 'i').test(text) && !sender.toLowerCase().includes(b));
  const officialSender = isOfficialBrandDomain(reg.domain);
  if (claimed && !BRANDS[claimed].includes(reg.domain)) {
    flags.push(mk('sender-mismatch', 'Sender domain does not match claimed brand', `Message mentions ${claimed} but was sent from ${reg.domain} (expected ${BRANDS[claimed][0]}).`, 30));
  } else if (!claimed && !officialSender && /\b(security|support|billing|admin|helpdesk|noreply|no-reply)\b/i.test(m[0]) && SUSPICIOUS_TLDS.has(reg.tld)) {
    flags.push(mk('sender-generic', 'Generic "support" sender on throwaway domain', `${m[0]} uses a low-trust domain.`, 15));
  }
  const replyTo = body.match(/reply[- ]to:\s*([\w.+-]+@([a-z0-9.-]+))/i);
  if (replyTo && registrableDomain(replyTo[2].toLowerCase()).domain !== reg.domain) {
    flags.push(mk('reply-mismatch', 'Reply-To differs from sender', `Replies go to ${replyTo[2]} instead of ${reg.domain}.`, 25));
  }
  return flags;
}

function messageChecklist(flags: Flag[], severity: Severity): string[] {
  const ids = new Set(flags.map((f) => f.id));
  const has = (p: string) => [...ids].some((i) => i.includes(p));
  const list: string[] = [];
  if (severity === 'Safe') {
    return ['No strong scam indicators found. Still verify unexpected requests through a channel you already trust.'];
  }
  list.push('Pause. Do not reply, click or pay under pressure; real organisations allow time to verify.');
  if (ids.has('otp')) list.push('Never share OTP, PIN, CVV or passwords; staff will never ask for them.');
  if (ids.has('remote-access')) list.push('Do NOT install AnyDesk / TeamViewer or any screen-sharing app. If already installed, uninstall and disconnect from the internet.');
  if (ids.has('upi-collect')) list.push('Decline the UPI collect request. Remember: you never enter a PIN to RECEIVE money.');
  if (ids.has('payment-ask') || ids.has('invoice')) list.push('Verify payment/bank-detail changes by calling a number you already have on file.');
  if (has('sender') || ids.has('reply-mismatch')) list.push('Inspect the full sender address and headers; display names are easily forged.');
  if (has('url-') || has('typosquat') || has('homoglyph') || ids.has('link-shortener')) list.push('Do not open the links. Visit the official site by typing its address.');
  if (ids.has('attachment')) list.push('Do not open attachments or enable macros; scan with antivirus first.');
  list.push('If money moved: call your bank immediately, then report at your national cyber-crime helpline (India: 1930 / cybercrime.gov.in).');
  list.push('If credentials were shared: change passwords, enable 2FA and revoke active sessions.');
  list.push('Block the sender and report the message as phishing/spam.');
  return list;
}

export function analyzeMessage(input: MessageInput, now: Date = new Date()): Report {
  const body = input.body ?? '';
  const sender = input.sender?.trim() ?? '';
  const flags: Flag[] = [];

  for (const r of MESSAGE_RULES) {
    const m = body.match(r.re);
    if (m) flags.push(mk(r.id, r.title, `${r.detail} (matched: "${m[0].trim().slice(0, 60)}")`, r.weight));
  }

  // Combined-lure bonus: urgency + credential/money ask is the core phishing pattern
  const ids = new Set(flags.map((f) => f.id));
  if ((ids.has('urgency') || ids.has('fear')) && (ids.has('otp') || ids.has('payment-ask') || ids.has('upi-collect') || ids.has('kyc'))) {
    flags.push(mk('combo', 'Pressure + sensitive ask', 'Urgency combined with a request for money or credentials is the hallmark of social engineering.', 15));
  }

  for (const url of extractUrls(body)) {
    const sub = analyzeUrlInternal(url);
    const important = sub.flags.filter((f) => f.weight >= 10 || f.id === 'shortener');
    for (const f of important) {
      if (f.id === 'shortener') flags.push({ ...f, id: 'link-shortener', title: `Link: ${f.title}`, detail: `${url} — ${f.detail}` });
      else flags.push({ ...f, id: `url-${f.id}`, title: `Link: ${f.title}`, detail: `${url} — ${f.detail}`, weight: Math.round(f.weight * 0.8) });
    }
  }

  if (sender) flags.push(...senderFindings(sender, body));

  const score = clamp(flags.reduce((s, f) => s + f.weight, 0));
  const severity = severityFor(score);
  return {
    kind: 'message',
    input: sender ? `From: ${sender}\n${body.trim()}` : body.trim(),
    score, severity,
    flags: flags.sort((a, b) => b.weight - a.weight),
    checklist: messageChecklist(flags, severity),
    generatedAt: now.toISOString(),
  };
}

/* ------------------------------ export ------------------------------ */

export function reportToJSON(r: Report): string {
  return JSON.stringify(r, null, 2);
}

export function reportToText(r: Report): string {
  const lines = [
    'PHISHVAULT INCIDENT REPORT',
    '==========================',
    `Generated : ${r.generatedAt}`,
    `Type      : ${r.kind === 'url' ? 'URL scan' : 'Message analysis'}`,
    `Risk score: ${r.score}/100 (${r.severity})`,
    '',
    'Input:',
    ...r.input.split('\n').map((l) => `  ${l}`),
    '',
    `Evidence (${r.flags.length}):`,
    ...(r.flags.length ? r.flags.map((f) => `  [${f.level.toUpperCase()} +${f.weight}] ${f.title}: ${f.detail}`) : ['  none']),
    '',
    'Safe-action checklist:',
    ...r.checklist.map((c, i) => `  ${i + 1}. ${c}`),
    '',
    'Analysis ran 100% locally; no data left the browser.',
  ];
  return lines.join('\n');
}
