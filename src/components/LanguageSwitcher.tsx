import React from 'react';
import { Globe } from 'lucide-react';
import { useI18n } from '../i18n';
import { LOCALE_OPTIONS } from '../i18n/types';

export const LanguageSwitcher: React.FC<{ compact?: boolean }> = ({ compact = false }) => {
  const { locale, setLocale } = useI18n();

  if (compact) {
    return (
      <div className="inline-flex items-center gap-1 p-1 rounded-xl bg-[#11151E] border border-[#232A3B]">
        <Globe className="w-3.5 h-3.5 text-[#8B95A9] ml-2 mr-0.5 shrink-0" aria-hidden="true" />
        {LOCALE_OPTIONS.map((opt) => {
          const active = locale === opt.code;
          return (
            <button
              key={opt.code}
              type="button"
              aria-pressed={active}
              onClick={() => setLocale(opt.code)}
              className={`min-h-[32px] px-2.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'bg-[#1D2434] text-[#F3F5F8]'
                  : 'text-[#8B95A9] hover:text-[#F3F5F8]'
              }`}
            >
              {opt.nativeLabel}
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div className="grid grid-cols-3 gap-2">
      {LOCALE_OPTIONS.map((opt) => {
        const active = locale === opt.code;
        return (
          <button
            key={opt.code}
            type="button"
            aria-pressed={active}
            onClick={() => setLocale(opt.code)}
            className={`min-h-[44px] px-3 rounded-xl text-xs font-medium transition-colors whitespace-nowrap ${
              active
                ? 'bg-emerald-500 text-[#04140D] font-semibold'
                : 'bg-[#090B10] border border-[#232A3B] text-[#8B95A9] hover:text-[#F3F5F8]'
            }`}
          >
            {opt.nativeLabel}
          </button>
        );
      })}
    </div>
  );
};
