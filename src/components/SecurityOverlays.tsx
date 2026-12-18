import React, { useCallback } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Eraser,
  RefreshCw,
  WifiOff,
  X,
} from 'lucide-react';
import { useI18n } from '../i18n';
import { useClipboardActions, useClipboardState } from './ClipboardGuardContext';

interface SecurityOverlaysProps {
  isOnline: boolean;
  toastMessage: string | null;
  pwaUpdateReady?: boolean;
  onApplyPwaUpdate?: () => void;
  onDismissPwaUpdate?: () => void;
}

export const SecurityOverlays: React.FC<SecurityOverlaysProps> = React.memo(
  ({ isOnline, toastMessage, pwaUpdateReady = false, onApplyPwaUpdate, onDismissPwaUpdate }) => {
    const { t } = useI18n();
    const clipboardState = useClipboardState();
    const { clearNow } = useClipboardActions();

    const handleClearClipboardNow = useCallback(() => {
      void clearNow(false);
    }, [clearNow]);

    const maxSeconds = Math.max(1, clipboardState.totalSeconds);
    const clampedRemaining = Math.max(0, Math.min(clipboardState.remainingSeconds, maxSeconds));

    const showToast = Boolean(toastMessage && !clipboardState.active);
    const showRecentlyCleared = Boolean(clipboardState.recentlyCleared && !clipboardState.active);
    const showPendingClear = Boolean(clipboardState.pendingClear && !clipboardState.active);
    const showPwaUpdate = Boolean(pwaUpdateReady && !clipboardState.active);
    const hasBottomStack = showToast || showRecentlyCleared || showPendingClear || showPwaUpdate;

    return (
      <>
        {!isOnline && (
          <div
            role="status"
            className="fixed top-[calc(4rem+env(safe-area-inset-top))] lg:top-4 right-4 z-40 flex items-center gap-2 rounded-xl bg-[#171C28] border border-amber-500/40 px-3.5 py-2 text-xs font-medium text-amber-300 shadow-lg"
          >
            <WifiOff className="w-3.5 h-3.5 shrink-0" />
            <span>{t.overlays.offlineBanner}</span>
          </div>
        )}

        {hasBottomStack && (
          <div className="fixed bottom-[calc(5rem+env(safe-area-inset-bottom))] lg:bottom-6 right-4 left-4 sm:left-auto z-40 flex flex-col items-stretch sm:items-end gap-2 pointer-events-none">
            {showPwaUpdate && (
              <div
                role="status"
                aria-live="polite"
                className="pointer-events-auto flex items-center justify-between gap-3 rounded-xl bg-[#141A26] border border-emerald-500/40 px-4 py-3 text-xs font-medium text-[#F3F5F8] shadow-xl sm:max-w-[400px]"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <RefreshCw className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>{t.overlays.pwaUpdateReady}</span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {onApplyPwaUpdate && (
                    <button
                      type="button"
                      onClick={onApplyPwaUpdate}
                      className="min-h-[36px] px-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-xs font-semibold transition-colors whitespace-nowrap"
                    >
                      {t.overlays.pwaUpdateReload}
                    </button>
                  )}
                  {onDismissPwaUpdate && (
                    <button
                      type="button"
                      onClick={onDismissPwaUpdate}
                      aria-label={t.common.close}
                      className="min-w-[36px] min-h-[36px] rounded-lg flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8] hover:bg-[#171C28] transition-colors"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            )}

            {showToast && (
              <div
                role="status"
                className="pointer-events-auto flex items-center gap-2.5 rounded-xl bg-[#171C28] border border-emerald-500/35 px-4 py-3 text-xs font-medium text-[#F3F5F8] shadow-xl"
              >
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>{toastMessage}</span>
              </div>
            )}

            {showRecentlyCleared && (
              <div
                role="status"
                className="pointer-events-auto flex items-center gap-2.5 rounded-xl bg-[#171C28] border border-[#313B52] px-4 py-3 text-xs font-medium text-[#C8D0DF] shadow-xl"
              >
                <Eraser className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>{t.overlays.clipboardCleared}</span>
              </div>
            )}

            {showPendingClear && (
              <div
                role="status"
                aria-live="polite"
                className="pointer-events-auto flex items-center justify-between gap-3 rounded-xl bg-[#141A26] border border-amber-500/40 px-4 py-3 text-xs font-medium text-amber-200 shadow-xl sm:max-w-[400px]"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>{t.overlays.clipboardPendingClear}</span>
                </div>
                <button
                  type="button"
                  onClick={handleClearClipboardNow}
                  className="min-h-[36px] px-3 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-xs font-semibold text-amber-300 transition-colors whitespace-nowrap shrink-0"
                >
                  {t.overlays.clearNowBtn}
                </button>
              </div>
            )}
          </div>
        )}

        {clipboardState.active && (
          <div
            role="status"
            aria-live="polite"
            className="fixed bottom-[calc(5rem+env(safe-area-inset-bottom))] lg:bottom-6 right-4 left-4 sm:left-auto sm:w-[360px] z-50 rounded-2xl bg-[#141A26] border border-amber-500/40 shadow-2xl overflow-hidden"
          >
            <div className="px-4 py-3 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <ClipboardCheck className="w-4 h-4 text-amber-400 shrink-0" />
                <div className="min-w-0">
                  <p className="text-xs font-semibold text-[#F3F5F8] truncate">
                    {t.overlays.copiedLabel(clipboardState.label)}
                  </p>
                  <p className="text-[11px] text-amber-300 font-mono tabular-nums mt-0.5">
                    {t.overlays.clipboardCountdown(clipboardState.remainingSeconds)}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleClearClipboardNow}
                className="min-h-[36px] px-3 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-xs font-semibold text-amber-300 transition-colors whitespace-nowrap shrink-0"
              >
                {t.overlays.clearNowBtn}
              </button>
            </div>
            <progress
              value={clampedRemaining}
              max={maxSeconds}
              aria-label={t.overlays.clipboardCountdown(clipboardState.remainingSeconds)}
              className="block h-1 w-full appearance-none border-0 bg-[#232A3B] [&::-webkit-progress-bar]:bg-[#232A3B] [&::-webkit-progress-value]:bg-amber-400 [&::-webkit-progress-value]:transition-[width] [&::-webkit-progress-value]:duration-200 [&::-webkit-progress-value]:ease-linear [&::-moz-progress-bar]:bg-amber-400"
            />
          </div>
        )}
      </>
    );
  }
);
