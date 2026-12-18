import type { Locale } from '../i18n/types';

export interface RelativeTimeLabels {
  justNow: string;
  minutesAgo: (mins: number) => string;
  hoursAgo: (hours: number) => string;
  daysAgo: (days: number) => string;
}

export function formatCountdown(totalSeconds: number): string {
  const safe = Number.isFinite(totalSeconds) ? Math.max(0, Math.floor(totalSeconds)) : 0;
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function formatRelativeTime(
  timestamp: number,
  labels: RelativeTimeLabels,
  locale: Locale = 'zh-TW'
): string {
  if (!Number.isFinite(timestamp)) {
    return '—';
  }
  const diffMs = Math.max(0, Date.now() - timestamp);
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 1) {
    return labels.justNow;
  }
  if (mins < 60) {
    return labels.minutesAgo(mins);
  }
  const hours = Math.floor(mins / 60);
  if (hours < 24) {
    return labels.hoursAgo(hours);
  }
  const days = Math.floor(hours / 24);
  if (days < 30) {
    return labels.daysAgo(days);
  }
  const intlLocale = locale === 'zh-TW' ? 'zh-Hant' : locale;
  return new Date(timestamp).toLocaleDateString(intlLocale, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function formatDateTime(
  timestamp: number | null,
  locale: Locale = 'zh-TW',
  emptyLabel: string = '—'
): string {
  if (timestamp === null || !Number.isFinite(timestamp)) {
    return emptyLabel;
  }
  const intlLocale = locale === 'zh-TW' ? 'zh-Hant' : locale;
  return new Date(timestamp).toLocaleString(intlLocale, {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/;
const EXPLICIT_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const HOST_WITH_PORT_RE = /^(?:localhost|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+):(\d{1,5})(?:[/?#]|$)/i;

export function safeExternalUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) return null;

  let candidate: string;
  if (/^https?:\/\//i.test(trimmed)) {
    candidate = trimmed;
  } else if (trimmed.startsWith('//')) {
    return null;
  } else if (EXPLICIT_SCHEME_RE.test(trimmed)) {
    // Allow bare host:port (e.g. localhost:3000 or example.com:8443), reject all non-HTTP(S) URI schemes
    const portMatch = HOST_WITH_PORT_RE.exec(trimmed);
    const port = portMatch ? Number(portMatch[1]) : 0;
    if (!portMatch || port < 1 || port > 65535) {
      return null;
    }
    candidate = `https://${trimmed}`;
  } else {
    candidate = `https://${trimmed}`;
  }

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function extractDomain(raw: string): string {
  const safe = safeExternalUrl(raw);
  if (!safe) return '';
  try {
    return new URL(safe).hostname.replace(/^www\./i, '');
  } catch {
    return '';
  }
}
