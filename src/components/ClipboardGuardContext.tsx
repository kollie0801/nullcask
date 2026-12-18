import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef } from 'react';
import { useClipboardGuard, type ClipboardGuardState } from '../hooks/useClipboardGuard';
import type { ClipboardClearSeconds } from '../types/vault';

export interface ClipboardGuardActions {
  copySensitive: (value: string, label: string) => Promise<boolean>;
  clearNow: (silent?: boolean) => Promise<void>;
  clearIfActive: (silent?: boolean) => Promise<void>;
}

const ClipboardStateContext = createContext<ClipboardGuardState | null>(null);
const ClipboardActionsContext = createContext<ClipboardGuardActions | null>(null);

interface ClipboardGuardProviderProps {
  clearAfterSeconds: ClipboardClearSeconds;
  children: React.ReactNode;
}

/**
 * Isolates the 1-second clipboard countdown state inside its own Provider so that
 * passing app JSX as `children` prevents App and workspace views from re-rendering
 * every second while a copied secret countdown is active.
 */
export const ClipboardGuardProvider: React.FC<ClipboardGuardProviderProps> = ({
  clearAfterSeconds,
  children,
}) => {
  const { clipboardState, copySensitive, clearNow } = useClipboardGuard(clearAfterSeconds);

  const activeRef = useRef(clipboardState.active);
  const clearNowRef = useRef(clearNow);

  useEffect(() => {
    activeRef.current = clipboardState.active;
    clearNowRef.current = clearNow;
  }, [clipboardState.active, clearNow]);

  const clearIfActive = useCallback(async (silent = true) => {
    if (activeRef.current) {
      await clearNowRef.current(silent);
    }
  }, []);

  const actions = useMemo<ClipboardGuardActions>(
    () => ({ copySensitive, clearNow, clearIfActive }),
    [copySensitive, clearNow, clearIfActive]
  );

  return (
    <ClipboardActionsContext.Provider value={actions}>
      <ClipboardStateContext.Provider value={clipboardState}>
        {children}
      </ClipboardStateContext.Provider>
    </ClipboardActionsContext.Provider>
  );
};

export function useClipboardState(): ClipboardGuardState {
  const ctx = useContext(ClipboardStateContext);
  if (!ctx) {
    throw new Error('useClipboardState must be used within ClipboardGuardProvider');
  }
  return ctx;
}

export function useClipboardActions(): ClipboardGuardActions {
  const ctx = useContext(ClipboardActionsContext);
  if (!ctx) {
    throw new Error('useClipboardActions must be used within ClipboardGuardProvider');
  }
  return ctx;
}
