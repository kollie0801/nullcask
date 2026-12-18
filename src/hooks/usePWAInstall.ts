import { useCallback, useEffect, useState } from 'react';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
}

interface PWAInstallSnapshot {
  deferredPrompt: BeforeInstallPromptEvent | null;
  isInstalled: boolean;
}

function detectStandalone(): boolean {
  if (typeof window === 'undefined') return false;
  return (
    window.matchMedia('(display-mode: standalone)').matches ||
    (window.navigator as unknown as { standalone?: boolean }).standalone === true
  );
}

function detectIOS(): boolean {
  if (typeof window === 'undefined') return false;
  const ua = window.navigator.userAgent.toLowerCase();
  if (/iphone|ipad|ipod/.test(ua)) return true;
  return ua.includes('macintosh') && window.navigator.maxTouchPoints > 1;
}

let snapshot: PWAInstallSnapshot = {
  deferredPrompt: null,
  isInstalled: detectStandalone(),
};

const subscribers = new Set<() => void>();

function notifySubscribers() {
  for (const subscriber of subscribers) {
    subscriber();
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('beforeinstallprompt', (e: Event) => {
    e.preventDefault();
    snapshot = {
      ...snapshot,
      deferredPrompt: e as BeforeInstallPromptEvent,
    };
    notifySubscribers();
  });

  window.addEventListener('appinstalled', () => {
    snapshot = {
      deferredPrompt: null,
      isInstalled: true,
    };
    notifySubscribers();
  });
}

export function usePWAInstall() {
  const [state, setState] = useState<PWAInstallSnapshot>(snapshot);
  const [isIOS] = useState<boolean>(detectIOS);

  useEffect(() => {
    const handleChange = () => {
      setState(snapshot);
    };
    subscribers.add(handleChange);
    handleChange();
    return () => {
      subscribers.delete(handleChange);
    };
  }, []);

  const install = useCallback(async () => {
    const promptEvent = snapshot.deferredPrompt;
    if (!promptEvent) return false;
    // BeforeInstallPromptEvent.prompt() is single-use; clear unconditionally once invoked
    snapshot = {
      ...snapshot,
      deferredPrompt: null,
    };
    notifySubscribers();
    try {
      await promptEvent.prompt();
      const { outcome } = await promptEvent.userChoice;
      if (outcome === 'accepted') {
        snapshot = {
          deferredPrompt: null,
          isInstalled: true,
        };
        notifySubscribers();
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }, []);

  return {
    isInstallable: Boolean(state.deferredPrompt),
    isInstalled: state.isInstalled,
    isIOS,
    install,
  };
}
