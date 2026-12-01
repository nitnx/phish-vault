import { describe, expect, it } from 'vitest';
import {
  analyzeMessage, analyzeUrl, decodeHostname, levenshtein, reportToJSON, reportToText, severityFor,
} from './scanner';
import { PRESETS } from '../presets';

const ids = (r: { flags: { id: string }[] }) => r.flags.map((f) => f.id);

describe('levenshtein', () => {
  it('computes edit distance', () => {
    expect(levenshtein('paypal', 'paypa1')).toBe(1);
    expect(levenshtein('kitten', 'sitting')).toBe(3);
    expect(levenshtein('', 'abc')).toBe(3);
  });
});

describe('URL analysis', () => {
  it('decodes punycode hostnames', () => {
    expect(decodeHostname('xn--bcher-kva.example')).toBe('bücher.example');
  });

  it('detects Cyrillic homoglyph spoof of a brand', () => {
    const r = analyzeUrl('https://p\u0430ypal.com/signin');
    expect(ids(r)).toContain('homoglyph-brand');
    expect(r.severity).toBe('Critical');
  });

  it('detects Greek lookalike spoof', () => {
    const r = analyzeUrl('https://g\u03BF\u03BFgle.com');
    expect(ids(r)).toContain('homoglyph-brand');
  });

  it('detects Levenshtein typosquatting', () => {
    const r = analyzeUrl('https://www.paypa1.com/login');
    expect(ids(r)).toContain('typosquat');
    expect(r.score).toBeGreaterThanOrEqual(40);
    const r2 = analyzeUrl('https://micosoft.com');
    expect(ids(r2)).toContain('typosquat');
  });

  it('flags IP literals, at-signs and suspicious TLDs', () => {
    expect(ids(analyzeUrl('http://192.168.4.5/login'))).toContain('ip-literal');
    expect(ids(analyzeUrl('https://google.com@evil.example/'))).toContain('at-sign');
    expect(ids(analyzeUrl('https://free-prize.xyz'))).toContain('bad-tld');
  });

  it('flags excessive subdomains', () => {
    const r = analyzeUrl('https://a.b.c.login.example.com/');
    expect(ids(r)).toContain('subdomains');
  });

  it('scores clean URLs as Safe', () => {
    for (const u of ['https://github.com/vitejs/vite', 'https://www.google.com/search?q=cats', 'https://docs.paypal.com/']) {
      const r = analyzeUrl(u);
      expect(r.severity).toBe('Safe');
      expect(r.score).toBeLessThan(15);
    }
  });

  it('is deterministic', () => {
    const d = new Date(0);
    expect(analyzeUrl('http://paypa1.xyz/login', d)).toEqual(analyzeUrl('http://paypa1.xyz/login', d));
  });
});

describe('message analysis', () => {
  it('catches UPI collect + remote-access lures', () => {
    const p = PRESETS.find((x) => x.label === 'Fake UPI Collect Lure')!;
    const r = analyzeMessage({ body: p.value });
    expect(ids(r)).toEqual(expect.arrayContaining(['upi-collect', 'remote-access', 'link-shortener']));
    expect(['High Risk', 'Critical']).toContain(r.severity);
    expect(r.checklist.join(' ')).toMatch(/AnyDesk/);
  });

  it('flags OTP requests and mismatched sender', () => {
    const r = analyzeMessage({
      sender: 'alerts@paypa1-support.top',
      body: 'Your PayPal account is blocked. Reply with your OTP immediately to unlock.',
    });
    expect(ids(r)).toEqual(expect.arrayContaining(['otp', 'urgency', 'sender-mismatch']));
    expect(r.severity).toBe('Critical');
  });

  it('keeps a friendly message Safe', () => {
    const r = analyzeMessage({ body: 'Hey, lunch at 1pm tomorrow? Bring the slides.' });
    expect(r.score).toBe(0);
    expect(r.severity).toBe('Safe');
  });

  it('presets produce expected tiers', () => {
    const get = (l: string) => PRESETS.find((p) => p.label === l)!;
    expect(analyzeUrl(get('Homoglyph Bank Login').value).severity).toBe('Critical');
    expect(analyzeUrl(get('Clean GitHub URL').value).severity).toBe('Safe');
    const hr = get('Urgent HR Invoice');
    expect(analyzeMessage({ body: hr.value, sender: hr.sender }).severity).toBe('Critical');
  });
});

describe('scoring boundaries', () => {
  it('maps scores to tiers at the edges', () => {
    expect(severityFor(0)).toBe('Safe');
    expect(severityFor(14)).toBe('Safe');
    expect(severityFor(15)).toBe('Caution');
    expect(severityFor(39)).toBe('Caution');
    expect(severityFor(40)).toBe('High Risk');
    expect(severityFor(69)).toBe('High Risk');
    expect(severityFor(70)).toBe('Critical');
    expect(severityFor(100)).toBe('Critical');
  });

  it('caps score at 100 and exports reports', () => {
    const r = analyzeMessage({
      sender: 'x@paypa1.tk',
      body: 'URGENT blocked PayPal. Send OTP and PIN now, install AnyDesk, pay in gift cards. http://bit.ly/x http://1.2.3.4/login',
    });
    expect(r.score).toBe(100);
    expect(JSON.parse(reportToJSON(r)).severity).toBe('Critical');
    expect(reportToText(r)).toContain('100/100 (Critical)');
  });
});
