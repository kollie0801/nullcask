import { useCallback, useEffect, useRef, useState } from 'react';
import type { ClipboardClearSeconds } from '../types/vault';

export interface ClipboardGuardState {
  active: boolean;
  label: string;
  remainingSeconds: number;
  totalSeconds: number;
  recentlyCleared: boolean;
  pendingClear: boolean;
}

async function writeClipboardSafe(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to execCommand fallback
  }

  try {
    if (typeof document.hasFocus === 'function' && !document.hasFocus()) {
      return false;
    }
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    textarea.style.pointerEvents = 'none';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export function useClipboardGuard(clearAfterSeconds: ClipboardClearSeconds) {
  const [state, setState] = useState<ClipboardGuardState>({
    active: false,
    label: '',
    remainingSeconds: 0,
    totalSeconds: clearAfterSeconds,
    recentlyCleared: false,
    pendingClear: false,
  });

  const intervalRef = useRef<number | null>(null);
  const clearedToastRef = useRef<number | null>(null);
  const deadlineRef = useRef<number>(0);
  const pendingClearSilentRef = useRef<boolean>(false);

  const stopTimers = useCallback(() => {
    if (intervalRef.current !== null) {
      window.clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
    if (clearedToastRef.current !== null) {
      window.clearTimeout(clearedToastRef.current);
      clearedToastRef.current = null;
    }
  }, []);

  const clearNow = useCallback(
    async (silent: boolean = false) => {
      stopTimers();
      const cleared = await writeClipboardSafe('');
      if (!cleared) {
        pendingClearSilentRef.current = silent;
        setState({
          active: false,
          label: '',
          remainingSeconds: 0,
          totalSeconds: clearAfterSeconds,
          recentlyCleared: false,
          pendingClear: true,
        });
        return;
      }

      pendingClearSilentRef.current = false;
      if (silent) {
        setState({
          active: false,
          label: '',
          remainingSeconds: 0,
          totalSeconds: clearAfterSeconds,
          recentlyCleared: false,
          pendingClear: false,
        });
        return;
      }

      setState({
        active: false,
        label: '',
        remainingSeconds: 0,
        totalSeconds: clearAfterSeconds,
        recentlyCleared: true,
        pendingClear: false,
      });

      clearedToastRef.current = window.setTimeout(() => {
        setState((prev) => ({ ...prev, recentlyCleared: false }));
      }, 2400);
    },
    [clearAfterSeconds, stopTimers]
  );

  const copySensitive = useCallback(
    async (value: string, label: string): Promise<boolean> => {
      const ok = await writeClipboardSafe(value);
      if (!ok) return false;

      stopTimers();
      pendingClearSilentRef.current = false;
      deadlineRef.current = Date.now() + clearAfterSeconds * 1000;

      setState({
        active: true,
        label,
        remainingSeconds: clearAfterSeconds,
        totalSeconds: clearAfterSeconds,
        recentlyCleared: false,
        pendingClear: false,
      });

      intervalRef.current = window.setInterval(() => {
        const left = Math.ceil((deadlineRef.current - Date.now()) / 1000);
        if (left <= 0) {
          void clearNow(false);
        } else {
          setState((prev) =>
            prev.remainingSeconds === left ? prev : { ...prev, remainingSeconds: left }
          );
        }
      }, 1000);

      return true;
    },
    [clearAfterSeconds, clearNow, stopTimers]
  );

  // Automatically retry deferred clipboard clears when the tab regains focus or visibility
  useEffect(() => {
    if (!state.pendingClear) return;

    const handleFocus = () => {
      void clearNow(pendingClearSilentRef.current);
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        void clearNow(pendingClearSilentRef.current);
      }
    };

    window.addEventListener('focus', handleFocus);
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      window.removeEventListener('focus', handleFocus);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [state.pendingClear, clearNow]);

  useEffect(() => {
    return () => {
      stopTimers();
    };
  }, [stopTimers]);

  return {
    clipboardState: state,
    copySensitive,
    clearNow,
  };
}
