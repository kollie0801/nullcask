import { describe, expect, it } from 'vitest';
import {
  extractDomain,
  formatCountdown,
  formatDateTime,
  formatRelativeTime,
  safeExternalUrl,
  type RelativeTimeLabels,
} from '../format';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

const labels: RelativeTimeLabels = {
  justNow: 'JUST_NOW',
  minutesAgo: (mins) => `M:${mins}`,
  hoursAgo: (hours) => `H:${hours}`,
  daysAgo: (days) => `D:${days}`,
};

describe('formatCountdown', () => {
  it('formats zero as 00:00', () => {
    expect(formatCountdown(0)).toBe('00:00');
  });

  it('zero-pads minutes and seconds', () => {
    expect(formatCountdown(5)).toBe('00:05');
    expect(formatCountdown(65)).toBe('01:05');
    expect(formatCountdown(600)).toBe('10:00');
  });

  it('floors fractional seconds', () => {
    expect(formatCountdown(59.9)).toBe('00:59');
  });

  it('does not wrap minutes into hours', () => {
    expect(formatCountdown(3600)).toBe('60:00');
  });

  it('clamps negative and non-finite input to 00:00', () => {
    expect(formatCountdown(-1)).toBe('00:00');
    expect(formatCountdown(-3600)).toBe('00:00');
    expect(formatCountdown(Number.NaN)).toBe('00:00');
    expect(formatCountdown(Number.POSITIVE_INFINITY)).toBe('00:00');
  });
});

describe('formatRelativeTime', () => {
  it('returns justNow for timestamps under one minute old', () => {
    expect(formatRelativeTime(Date.now(), labels, 'en')).toBe('JUST_NOW');
    expect(formatRelativeTime(Date.now() - 30_000, labels, 'en')).toBe('JUST_NOW');
  });

  it('clamps future timestamps to justNow instead of negative values', () => {
    expect(formatRelativeTime(Date.now() + HOUR, labels, 'en')).toBe('JUST_NOW');
    expect(formatRelativeTime(Date.now() + 40 * DAY, labels, 'en')).toBe('JUST_NOW');
  });

  it('uses minutesAgo for 1-59 minutes', () => {
    expect(formatRelativeTime(Date.now() - 5 * MINUTE - 1_000, labels, 'en')).toBe('M:5');
    expect(formatRelativeTime(Date.now() - 59 * MINUTE - 1_000, labels, 'en')).toBe('M:59');
  });

  it('uses hoursAgo for 1-23 hours', () => {
    expect(formatRelativeTime(Date.now() - 2 * HOUR - 1_000, labels, 'en')).toBe('H:2');
    expect(formatRelativeTime(Date.now() - 23 * HOUR - 1_000, labels, 'en')).toBe('H:23');
  });

  it('uses daysAgo for 1-29 days', () => {
    expect(formatRelativeTime(Date.now() - 3 * DAY - 1_000, labels, 'en')).toBe('D:3');
    expect(formatRelativeTime(Date.now() - 29 * DAY - 1_000, labels, 'en')).toBe('D:29');
  });

  it('falls back to a localized absolute date for 30+ days', () => {
    const ts = Date.now() - 400 * DAY;
    const year = String(new Date(ts).getFullYear());
    for (const locale of ['en', 'zh-TW', 'ja'] as const) {
      const out = formatRelativeTime(ts, labels, locale);
      expect(out).toContain(year);
      expect(out.startsWith('D:')).toBe(false);
    }
  });

  it('does not hardcode locale strings (labels drive output)', () => {
    const ts = Date.now() - 10 * MINUTE - 1_000;
    expect(formatRelativeTime(ts, labels, 'en')).toBe('M:10');
    expect(formatRelativeTime(ts, labels, 'ja')).toBe('M:10');
    expect(formatRelativeTime(ts, labels, 'zh-TW')).toBe('M:10');
    expect(formatRelativeTime(ts, labels)).toBe('M:10');
  });

  it('returns an em dash for non-finite timestamps instead of Invalid Date', () => {
    expect(formatRelativeTime(Number.NaN, labels, 'en')).toBe('—');
    expect(formatRelativeTime(Number.POSITIVE_INFINITY, labels, 'en')).toBe('—');
    expect(formatRelativeTime(Number.NEGATIVE_INFINITY, labels, 'en')).toBe('—');
  });
});

describe('formatDateTime', () => {
  it('returns the provided emptyLabel for null or non-finite timestamps', () => {
    expect(formatDateTime(null, 'en', 'Never')).toBe('Never');
    expect(formatDateTime(null, 'ja', '未実施')).toBe('未実施');
    expect(formatDateTime(Number.NaN, 'en', 'Never')).toBe('Never');
  });

  it('defaults emptyLabel to an em dash', () => {
    expect(formatDateTime(null)).toBe('—');
    expect(formatDateTime(null, 'en')).toBe('—');
  });

  it('formats a real timestamp including the year', () => {
    const ts = new Date(2024, 2, 15, 13, 45).getTime();
    for (const locale of ['en', 'zh-TW', 'ja'] as const) {
      const out = formatDateTime(ts, locale, 'EMPTY');
      expect(out).not.toBe('EMPTY');
      expect(out).toContain('2024');
    }
  });
});

describe('safeExternalUrl', () => {
  it('accepts https and http URLs', () => {
    expect(safeExternalUrl('https://example.com')).toBe('https://example.com/');
    expect(safeExternalUrl('http://example.com/path?q=1')).toBe('http://example.com/path?q=1');
    expect(safeExternalUrl('HTTPS://Example.com/a')).toBe('https://example.com/a');
  });

  it('prepends https:// to bare domains and host:port targets', () => {
    expect(safeExternalUrl('example.com')).toBe('https://example.com/');
    expect(safeExternalUrl('accounts.google.com/signin')).toBe('https://accounts.google.com/signin');
    expect(safeExternalUrl('localhost:3000/login')).toBe('https://localhost:3000/login');
    expect(safeExternalUrl('example.com:8443')).toBe('https://example.com:8443/');
  });

  it('rejects protocol-relative URLs and control characters', () => {
    expect(safeExternalUrl('//evil.example.com/phish')).toBeNull();
    expect(safeExternalUrl('https://example.com/\nnewline')).toBeNull();
    expect(safeExternalUrl('example.com:99999')).toBeNull();
  });

  it('trims surrounding whitespace', () => {
    expect(safeExternalUrl('  example.com  ')).toBe('https://example.com/');
  });

  it('rejects empty and whitespace-only input', () => {
    expect(safeExternalUrl('')).toBeNull();
    expect(safeExternalUrl('   ')).toBeNull();
  });

  it('rejects javascript: URLs (any casing / whitespace)', () => {
    expect(safeExternalUrl('javascript:alert(1)')).toBeNull();
    expect(safeExternalUrl('JavaScript:alert(document.cookie)')).toBeNull();
    expect(safeExternalUrl('  javascript:void(0)')).toBeNull();
  });

  it('rejects data:, ftp:, file:, and other non-HTTP(S) schemes', () => {
    expect(safeExternalUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(safeExternalUrl('ftp://files.example.com/x')).toBeNull();
    expect(safeExternalUrl('file:///etc/passwd')).toBeNull();
    expect(safeExternalUrl('vbscript:msgbox(1)')).toBeNull();
    expect(safeExternalUrl('mailto:a@example.com')).toBeNull();
  });

  it('never returns a non-http(s) URL', () => {
    const inputs = [
      'example.com',
      'https://a.b',
      'javascript:alert(1)',
      'data:,x',
      'ftp://x',
      'blob:https://example.com/uuid',
    ];
    for (const input of inputs) {
      const out = safeExternalUrl(input);
      if (out !== null) {
        expect(/^https?:\/\//.test(out)).toBe(true);
      }
    }
  });
});

describe('extractDomain', () => {
  it('extracts hostname and strips leading www.', () => {
    expect(extractDomain('https://www.github.com/user/repo')).toBe('github.com');
    expect(extractDomain('WWW.Example.com')).toBe('example.com');
  });

  it('keeps non-www subdomains', () => {
    expect(extractDomain('sub.example.org/path')).toBe('sub.example.org');
    expect(extractDomain('http://login.bank.co.uk')).toBe('login.bank.co.uk');
  });

  it('returns empty string for unsafe or empty input', () => {
    expect(extractDomain('')).toBe('');
    expect(extractDomain('   ')).toBe('');
    expect(extractDomain('javascript:alert(1)')).toBe('');
    expect(extractDomain('data:text/plain,hi')).toBe('');
  });
});
