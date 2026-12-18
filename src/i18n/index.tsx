import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { zhTW } from './locales/zh-TW';
import type { Locale, Translations } from './types';

export const LOCALE_STORAGE_KEY = 'nullcask_locale';

const localeCache: Partial<Record<Locale, Translations>> = {
  'zh-TW': zhTW,
};

async function loadLocaleDictionary(locale: Locale): Promise<Translations> {
  const cached = localeCache[locale];
  if (cached) return cached;

  let loaded: Translations;
  if (locale === 'en') {
    loaded = (await import('./locales/en')).en;
  } else if (locale === 'ja') {
    loaded = (await import('./locales/ja')).ja;
  } else {
    loaded = zhTW;
  }
  localeCache[locale] = loaded;
  return loaded;
}

export function detectInitialLocale(): Locale {
  if (typeof window === 'undefined') return 'zh-TW';
  try {
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    if (saved === 'zh-TW' || saved === 'en' || saved === 'ja') {
      return saved;
    }
  } catch {
    // Ignore storage access errors
  }

  const navLang = (navigator.language || 'zh-TW').toLowerCase();
  if (navLang.startsWith('ja')) return 'ja';
  if (navLang.startsWith('zh')) return 'zh-TW';
  return 'en';
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: Translations;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [locale, setLocaleState] = useState<Locale>(detectInitialLocale);
  const [bundle, setBundle] = useState<{ locale: Locale; dict: Translations } | null>(() => {
    const cached = localeCache[locale];
    return cached ? { locale, dict: cached } : null;
  });
  const bundleRef = useRef(bundle);
  bundleRef.current = bundle;

  useEffect(() => {
    let active = true;
    const cached = localeCache[locale];
    if (cached) {
      setBundle({ locale, dict: cached });
      return;
    }
    void loadLocaleDictionary(locale)
      .then((dict) => {
        if (active) setBundle({ locale, dict });
      })
      .catch(() => {
        if (!active) return;
        const fallback = bundleRef.current ?? { locale: 'zh-TW' as Locale, dict: zhTW };
        setBundle(fallback);
        setLocaleState(fallback.locale);
      });
    return () => {
      active = false;
    };
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      // Ignore storage access errors
    }
  }, []);

  const activeLocale = bundle?.locale ?? 'zh-TW';
  const activeDict = bundle?.dict ?? zhTW;

  useEffect(() => {
    if (!bundle) return;
    const htmlLang = bundle.locale === 'zh-TW' ? 'zh-Hant' : bundle.locale;
    document.documentElement.lang = htmlLang;
    document.title = bundle.dict.documentTitle;
  }, [bundle]);

  const value = useMemo(
    () => ({ locale: activeLocale, setLocale, t: activeDict }),
    [activeLocale, setLocale, activeDict]
  );

  // Hold render briefly (<10ms) only on cold boot when initial non-default chunk is fetching
  if (!bundle) {
    return <div className="min-h-dvh bg-[#090B10]" />;
  }

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error('useI18n must be used within I18nProvider');
  }
  return ctx;
}
