import React, { createContext, useContext } from 'react';
import { Clock } from 'lucide-react';
import { useAutoLock } from '../hooks/useAutoLock';
import { useI18n } from '../i18n';
import { formatCountdown } from '../lib/format';
import type { AutoLockMinutes, LockReason } from '../types/vault';

const AutoLockRemainingContext = createContext<number>(0);

interface AutoLockProviderProps {
  enabled: boolean;
  timeoutMinutes: AutoLockMinutes;
  lockOnTabHide: boolean;
  onLock: (reason: LockReason) => void;
  children: React.ReactNode;
}

/**
 * Isolates the 1-second auto-lock tick inside its own Provider so that passing
 * workspace JSX as `children` prevents App and all views from re-rendering every second.
 */
export const AutoLockProvider: React.FC<AutoLockProviderProps> = ({
  enabled,
  timeoutMinutes,
  lockOnTabHide,
  onLock,
  children,
}) => {
  const { remainingSeconds } = useAutoLock({
    enabled,
    timeoutMinutes,
    lockOnTabHide,
    onLock,
  });

  return (
    <AutoLockRemainingContext.Provider value={remainingSeconds}>
      {children}
    </AutoLockRemainingContext.Provider>
  );
};

export const AutoLockCountdown: React.FC<{ variant: 'sidebar' | 'header' }> = ({ variant }) => {
  const { t } = useI18n();
  const remainingSeconds = useContext(AutoLockRemainingContext);
  const timerWarning = remainingSeconds <= 30;

  if (variant === 'sidebar') {
    return (
      <div className="flex items-center justify-between px-2 text-xs">
        <span className="flex items-center gap-1.5 text-[#8B95A9]">
          <Clock className="w-3.5 h-3.5" />
          <span>{t.nav.autoLockLabel}</span>
        </span>
        <span
          className={`font-mono tabular-nums font-semibold ${
            timerWarning ? 'text-amber-400' : 'text-[#C8D0DF]'
          }`}
        >
          {formatCountdown(remainingSeconds)}
        </span>
      </div>
    );
  }

  return (
    <span
      title={t.nav.autoLockLabel}
      className={`text-xs font-mono tabular-nums px-2 py-1 rounded-lg bg-[#11151E] border border-[#232A3B] ${
        timerWarning ? 'text-amber-400 border-amber-500/40' : 'text-[#8B95A9]'
      }`}
    >
      {formatCountdown(remainingSeconds)}
    </span>
  );
};
