import { useEffect, useRef, useState } from 'react';
import type { AutoLockMinutes, LockReason } from '../types/vault';

interface UseAutoLockOptions {
  enabled: boolean;
  timeoutMinutes: AutoLockMinutes;
  lockOnTabHide: boolean;
  onLock: (reason: LockReason) => void;
}

export function useAutoLock({
  enabled,
  timeoutMinutes,
  lockOnTabHide,
  onLock,
}: UseAutoLockOptions) {
  const totalSeconds = timeoutMinutes * 60;
  const [remainingSeconds, setRemainingSeconds] = useState(totalSeconds);
  const deadlineRef = useRef<number>(Date.now() + totalSeconds * 1000);
  const onLockRef = useRef(onLock);

  useEffect(() => {
    onLockRef.current = onLock;
  }, [onLock]);

  useEffect(() => {
    if (!enabled) {
      setRemainingSeconds(totalSeconds);
      return;
    }

    const resetTimer = () => {
      deadlineRef.current = Date.now() + totalSeconds * 1000;
      setRemainingSeconds(totalSeconds);
    };

    resetTimer();

    let lastActivityThrottle = 0;
    const handleActivity = () => {
      const now = Date.now();
      if (now - lastActivityThrottle < 500) return;
      lastActivityThrottle = now;
      deadlineRef.current = now + totalSeconds * 1000;
      setRemainingSeconds((prev) => (prev === totalSeconds ? prev : totalSeconds));
    };

    let locked = false;
    let intervalId = 0;
    const triggerLock = (reason: LockReason) => {
      if (locked) return;
      locked = true;
      window.clearInterval(intervalId);
      setRemainingSeconds(0);
      onLockRef.current(reason);
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'hidden' && lockOnTabHide) {
        triggerLock('tab-hidden');
        return;
      }
      if (document.visibilityState === 'visible') {
        const left = Math.ceil((deadlineRef.current - Date.now()) / 1000);
        if (left <= 0) {
          triggerLock('idle');
        } else {
          setRemainingSeconds(left);
        }
      }
    };

    const bubbleEvents: (keyof WindowEventMap)[] = ['pointerdown', 'keydown', 'touchstart'];
    for (const evt of bubbleEvents) {
      window.addEventListener(evt, handleActivity, { passive: true });
    }
    // Use capture so scroll events inside nested overflow-y-auto panes reset the idle timer
    window.addEventListener('scroll', handleActivity, { capture: true, passive: true });
    document.addEventListener('visibilitychange', handleVisibilityChange);

    intervalId = window.setInterval(() => {
      const left = Math.ceil((deadlineRef.current - Date.now()) / 1000);
      if (left <= 0) {
        triggerLock('idle');
      } else {
        setRemainingSeconds((prev) => (prev === left ? prev : left));
      }
    }, 1000);

    return () => {
      window.clearInterval(intervalId);
      for (const evt of bubbleEvents) {
        window.removeEventListener(evt, handleActivity);
      }
      window.removeEventListener('scroll', handleActivity, { capture: true });
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [enabled, totalSeconds, lockOnTabHide]);

  return { remainingSeconds };
}
