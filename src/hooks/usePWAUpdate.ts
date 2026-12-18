import { useCallback, useEffect, useState } from 'react';
import { registerSW } from 'virtual:pwa-register';

interface PWAUpdateSnapshot {
  needRefresh: boolean;
}

let snapshot: PWAUpdateSnapshot = {
  needRefresh: false,
};

let updateServiceWorkerFn: ((reloadPage?: boolean) => Promise<void>) | null = null;
let hasWaitingSW = false;
let preloadErrorDetected = false;
let initialized = false;

const subscribers = new Set<() => void>();

function notifySubscribers() {
  for (const subscriber of subscribers) {
    subscriber();
  }
}

function setNeedRefresh(next: boolean) {
  if (snapshot.needRefresh === next) return;
  snapshot = { needRefresh: next };
  notifySubscribers();
}

function ensureInitialized() {
  if (initialized || typeof window === 'undefined') return;
  initialized = true;

  updateServiceWorkerFn = registerSW({
    onNeedRefresh() {
      hasWaitingSW = true;
      setNeedRefresh(true);
    },
    onRegisterError() {
      // Service worker registration can be blocked in private browsing or restricted contexts.
    },
  });

  window.addEventListener('vite:preloadError', (event) => {
    event.preventDefault();
    preloadErrorDetected = true;
    setNeedRefresh(true);
  });
}

export interface PWAUpdateState {
  needRefresh: boolean;
  applyUpdate: () => Promise<void>;
  dismissUpdate: () => void;
}

export function usePWAUpdate(): PWAUpdateState {
  const [state, setState] = useState<PWAUpdateSnapshot>(snapshot);

  useEffect(() => {
    ensureInitialized();
    const handleChange = () => {
      setState(snapshot);
    };
    subscribers.add(handleChange);
    handleChange();
    return () => {
      subscribers.delete(handleChange);
    };
  }, []);

  const applyUpdate = useCallback(async () => {
    if (hasWaitingSW && updateServiceWorkerFn) {
      await updateServiceWorkerFn(true);
      return;
    }
    if (preloadErrorDetected && typeof window !== 'undefined') {
      window.location.reload();
    }
  }, []);

  const dismissUpdate = useCallback(() => {
    setNeedRefresh(false);
  }, []);

  return {
    needRefresh: state.needRefresh,
    applyUpdate,
    dismissUpdate,
  };
}
