import React, { useCallback, useRef, useState } from 'react';
import { Download, Smartphone, X } from 'lucide-react';
import { useModalBehavior } from '../hooks/useModalBehavior';
import { usePWAInstall } from '../hooks/usePWAInstall';
import { useI18n } from '../i18n';

interface PWAInstallButtonProps {
  variant?: 'compact' | 'panel';
}

export const PWAInstallButton: React.FC<PWAInstallButtonProps> = ({ variant = 'compact' }) => {
  const { t } = useI18n();
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  const closeGuide = useCallback(() => setShowGuide(false), []);
  useModalBehavior(showGuide, closeGuide, dialogRef);

  if (isInstalled) {
    if (variant === 'panel') {
      return (
        <div className="p-4 rounded-xl bg-[#090B10] border border-[#232A3B] text-xs text-emerald-400">
          {t.pwa.installedNotice}
        </div>
      );
    }
    return null;
  }

  if (isInstallable) {
    return (
      <button
        type="button"
        onClick={() => void install()}
        className={
          variant === 'panel'
            ? 'w-full min-h-[46px] px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-sm font-semibold flex items-center justify-center gap-2 transition-colors whitespace-nowrap'
            : 'w-full min-h-[42px] px-3.5 py-2 rounded-xl bg-[#171C28] hover:bg-[#202738] border border-[#232A3B] text-xs font-medium text-[#F3F5F8] flex items-center justify-center gap-2 transition-colors whitespace-nowrap'
        }
      >
        <Download className="w-4 h-4 shrink-0" />
        <span>{t.pwa.installBtn}</span>
      </button>
    );
  }

  if (isIOS || variant === 'panel') {
    const steps = isIOS ? t.pwa.iosSteps : t.pwa.androidSteps;
    return (
      <>
        <button
          type="button"
          onClick={() => setShowGuide(true)}
          className={
            variant === 'panel'
              ? 'w-full min-h-[44px] px-4 py-2.5 rounded-xl bg-[#171C28] hover:bg-[#202738] border border-[#232A3B] text-xs font-medium text-[#F3F5F8] flex items-center justify-center gap-2 transition-colors whitespace-nowrap'
              : 'w-full min-h-[42px] px-3.5 py-2 rounded-xl bg-[#171C28] hover:bg-[#202738] border border-[#232A3B] text-xs font-medium text-[#C8D0DF] flex items-center justify-center gap-2 transition-colors whitespace-nowrap'
          }
        >
          <Smartphone className="w-4 h-4 shrink-0 text-emerald-400" />
          <span>{isIOS ? t.pwa.iosInstallBtn : t.pwa.androidGuideBtn}</span>
        </button>

        {showGuide && (
          <div
            ref={dialogRef}
            tabIndex={-1}
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
            role="dialog"
            aria-modal="true"
            aria-labelledby="pwa-guide-title"
            onClick={() => setShowGuide(false)}
          >
            <div
              className="w-full max-w-sm rounded-2xl bg-[#11151E] border border-[#232A3B] p-6 space-y-4"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between">
                <h3 id="pwa-guide-title" className="text-base font-semibold text-[#F3F5F8]">
                  {isIOS ? t.pwa.iosModalTitle : t.pwa.androidModalTitle}
                </h3>
                <button
                  type="button"
                  onClick={() => setShowGuide(false)}
                  aria-label={t.common.close}
                  className="min-w-[40px] min-h-[40px] rounded-lg flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <ol className="text-xs text-[#C8D0DF] space-y-2 leading-relaxed list-decimal list-inside">
                {steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
              <button
                type="button"
                onClick={() => setShowGuide(false)}
                className="w-full h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-sm font-semibold transition-colors"
              >
                {t.common.gotIt}
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
};
