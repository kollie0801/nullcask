import React from 'react';
import { AlertTriangle, CheckCircle2, ClipboardCheck, Eraser, WifiOff } from 'lucide-react';
import type { ClipboardGuardState } from '../hooks/useClipboardGuard';
import { useI18n } from '../i18n';

interface SecurityOverlaysProps {
  clipboardState: ClipboardGuardState;
  isOnline: boolean;
  toastMessage: string | null;
  onClearClipboardNow: () => void;
}

export const SecurityOverlays: React.FC<SecurityOverlaysProps> = ({
  clipboardState,
  isOnline,
  toastMessage,
  onClearClipboardNow,
}) => {
  const { t } = useI18n();
  const progressPercent =
    clipboardState.totalSeconds > 0
      ? Math.max(
          0,
          Math.min(100, (clipboardState.remainingSeconds / clipboardState.totalSeconds) * 100)
        )
      : 0;

  const showToast = Boolean(toastMessage && !clipboardState.active);
  const showRecentlyCleared = Boolean(clipboardState.recentlyCleared && !clipboardState.active);
  const showPendingClear = Boolean(clipboardState.pendingClear && !clipboardState.active);
  const hasBottomStack = showToast || showRecentlyCleared || showPendingClear;

  return (
    <>
      {!isOnline && (
        <div
          role="status"
          className="fixed top-16 lg:top-4 right-4 z-40 flex items-center gap-2 rounded-xl bg-[#171C28] border border-amber-500/40 px-3.5 py-2 text-xs font-medium text-amber-300 shadow-lg"
        >
          <WifiOff className="w-3.5 h-3.5 shrink-0" />
          <span>{t.overlays.offlineBanner}</span>
        </div>
      )}

      {hasBottomStack && (
        <div className="fixed bottom-20 lg:bottom-6 right-4 left-4 sm:left-auto z-40 flex flex-col items-stretch sm:items-end gap-2 pointer-events-none">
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
                onClick={onClearClipboardNow}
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
          className="fixed bottom-20 lg:bottom-6 right-4 left-4 sm:left-auto sm:w-[360px] z-50 rounded-2xl bg-[#141A26] border border-amber-500/40 shadow-2xl overflow-hidden"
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
              onClick={onClearClipboardNow}
              className="min-h-[36px] px-3 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-xs font-semibold text-amber-300 transition-colors whitespace-nowrap shrink-0"
            >
              {t.overlays.clearNowBtn}
            </button>
          </div>
          <div className="h-1 bg-[#232A3B] w-full">
            <div
              className="h-full bg-amber-400 transition-[width] duration-200 ease-linear"
              style={{ width: `${progressPercent}%` }}
            />
          </div>
        </div>
      )}
    </>
  );
};
