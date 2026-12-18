import React, {
  Suspense,
  lazy,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { HardDriveDownload, KeyRound, Lock, Plus, RefreshCw, Shield, ShieldAlert } from 'lucide-react';
import { AutoLockCountdown, AutoLockProvider } from './components/AutoLockTimer';
import { ClipboardGuardProvider, useClipboardActions } from './components/ClipboardGuardContext';
import { CredentialDetail } from './components/CredentialDetail';
import { CredentialList } from './components/CredentialList';
import { LockScreen } from './components/LockScreen';
import { PWAInstallButton } from './components/PWAInstallButton';
import { SecurityOverlays } from './components/SecurityOverlays';
import { VaultBrandMark } from './components/VaultBrandMark';
import { useModalBehavior } from './hooks/useModalBehavior';
import { useOnlineStatus } from './hooks/useOnlineStatus';
import { usePWAUpdate } from './hooks/usePWAUpdate';
import { useVaultSession } from './hooks/useVaultSession';
import { useI18n } from './i18n';
import {
  DEFAULT_SECURITY_SETTINGS,
  type ActiveTab,
  type ClipboardClearSeconds,
  type CredentialCategory,
  type CredentialInput,
  type EncryptedVaultBlob,
  type VaultCredential,
} from './types/vault';

const OnboardingView = lazy(() =>
  import('./components/OnboardingView').then((m) => ({ default: m.OnboardingView }))
);
const BackupSyncView = lazy(() =>
  import('./components/BackupSyncView').then((m) => ({ default: m.BackupSyncView }))
);
const SecuritySettingsView = lazy(() =>
  import('./components/SecuritySettingsView').then((m) => ({ default: m.SecuritySettingsView }))
);
const CredentialEditorModal = lazy(() =>
  import('./components/CredentialEditorModal').then((m) => ({ default: m.CredentialEditorModal }))
);

interface AppContentProps {
  onClipboardClearSecondsChange: (seconds: ClipboardClearSeconds) => void;
}

function AppContent({ onClipboardClearSecondsChange }: AppContentProps) {
  const { t } = useI18n();
  const { copySensitive, clearIfActive } = useClipboardActions();

  // Workspace UI state
  const [activeTab, setActiveTab] = useState<ActiveTab>('vault');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeCategory, setActiveCategory] = useState<CredentialCategory | 'all'>('all');
  const [favoritesOnly, setFavoritesOnly] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [isDesktop, setIsDesktop] = useState<boolean>(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(min-width: 1024px)').matches
      : true
  );
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingCredential, setEditingCredential] = useState<VaultCredential | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const mobileDetailRef = useRef<HTMLDivElement | null>(null);

  const isOnline = useOnlineStatus();
  const { needRefresh, applyUpdate, dismissUpdate } = usePWAUpdate();
  const handleApplyPwaUpdate = useCallback(() => {
    void applyUpdate();
  }, [applyUpdate]);

  const showToast = useCallback((message: string) => {
    setToastMessage(message);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMessage(null);
      toastTimerRef.current = null;
    }, 2800);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const clearWorkspaceUi = useCallback(
    (fullReset: boolean) => {
      setSelectedId(null);
      setMobileDetailOpen(false);
      setEditorOpen(false);
      setEditingCredential(null);
      setSearchQuery('');
      if (fullReset) {
        setActiveTab('vault');
        setActiveCategory('all');
        setFavoritesOnly(false);
        setToastMessage(null);
      }
      void clearIfActive(true);
    },
    [clearIfActive]
  );

  const handleSessionLocked = useCallback(() => clearWorkspaceUi(false), [clearWorkspaceUi]);
  const handleSessionReset = useCallback(() => clearWorkspaceUi(true), [clearWorkspaceUi]);

  const vault = useVaultSession({
    t,
    onToast: showToast,
    onLocked: handleSessionLocked,
    onReset: handleSessionReset,
  });

  useEffect(() => {
    onClipboardClearSecondsChange(vault.settings.clipboardClearSeconds);
  }, [vault.settings.clipboardClearSeconds, onClipboardClearSecondsChange]);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mql = window.matchMedia('(min-width: 1024px)');
    const handleMediaChange = (e: MediaQueryListEvent) => {
      setIsDesktop(e.matches);
      if (e.matches) {
        setMobileDetailOpen(false);
      }
    };
    setIsDesktop(mql.matches);
    if (mql.matches) {
      setMobileDetailOpen(false);
    }
    mql.addEventListener('change', handleMediaChange);
    return () => {
      mql.removeEventListener('change', handleMediaChange);
    };
  }, []);

  const closeMobileDetail = useCallback(() => setMobileDetailOpen(false), []);
  useModalBehavior(!isDesktop && mobileDetailOpen, closeMobileDetail, mobileDetailRef);

  const openNewCredentialModal = useCallback(() => {
    setEditingCredential(null);
    setEditorOpen(true);
  }, []);

  const closeEditorModal = useCallback(() => {
    setEditorOpen(false);
    setEditingCredential(null);
  }, []);

  const handleToggleFavorites = useCallback(() => {
    setFavoritesOnly((prev) => !prev);
  }, []);

  const handleSelectCredential = useCallback(
    (id: string) => {
      setSelectedId(id);
      if (!isDesktop) {
        setMobileDetailOpen(true);
      }
    },
    [isDesktop]
  );

  const handleQuickCopyPassword = useCallback(
    (cred: VaultCredential) => {
      void copySensitive(cred.password, t.runtime.copiedPasswordSuffix(cred.title));
    },
    [copySensitive, t.runtime]
  );

  const handleEditCredential = useCallback((cred: VaultCredential) => {
    setMobileDetailOpen(false);
    setEditingCredential(cred);
    setEditorOpen(true);
  }, []);

  const handleCreateVault = useCallback(
    async (options: { masterPassword: string; seedSamples: boolean; enableBiometric: boolean }) => {
      const firstId = await vault.createVault(options);
      setSelectedId(firstId);
    },
    [vault.createVault]
  );

  const handleRestoreVault = useCallback(
    async (blob: EncryptedVaultBlob, restoredCredentials: VaultCredential[], key: CryptoKey) => {
      const firstId = await vault.restoreVault(blob, restoredCredentials, key);
      setSelectedId(firstId);
    },
    [vault.restoreVault]
  );

  const handleUnlockWithPassword = useCallback(
    async (password: string) => {
      const firstId = await vault.unlockWithPassword(password);
      setSelectedId(firstId);
    },
    [vault.unlockWithPassword]
  );

  const handleUnlockWithBiometric = useCallback(async () => {
    const firstId = await vault.unlockWithBiometric();
    setSelectedId(firstId);
  }, [vault.unlockWithBiometric]);

  const handleSaveCredential = useCallback(
    async (data: CredentialInput) => {
      const focusId = await vault.saveCredential(data);
      setSelectedId(focusId);
    },
    [vault.saveCredential]
  );

  const handleDeleteCredential = useCallback(
    async (id: string) => {
      const nextSelectedId = await vault.deleteCredential(id);
      setSelectedId((prev) => (prev === id ? nextSelectedId : prev));
      setMobileDetailOpen(false);
    },
    [vault.deleteCredential]
  );

  const handleToggleFavorite = useCallback(
    (id: string) => {
      void vault.toggleFavorite(id);
    },
    [vault.toggleFavorite]
  );

  const handleImportCredentials = useCallback(
    async (incoming: VaultCredential[], mode: 'merge' | 'replace') => {
      const result = await vault.importCredentials(incoming, mode);
      if (mode === 'replace') {
        setSelectedId(result.firstId);
      } else if (result.firstId) {
        setSelectedId((prev) => prev ?? result.firstId);
      }
      return { added: result.added, updated: result.updated };
    },
    [vault.importCredentials]
  );

  const handleManualLock = useCallback(() => {
    vault.lockVault('manual');
  }, [vault.lockVault]);

  const deferredSearchQuery = useDeferredValue(searchQuery);

  const filteredCredentials = useMemo(() => {
    const q = deferredSearchQuery.trim().toLowerCase();
    return vault.credentials
      .filter((cred) => {
        if (favoritesOnly && !cred.favorite) return false;
        if (activeCategory !== 'all' && cred.category !== activeCategory) return false;
        if (!q) return true;
        return (
          cred.title.toLowerCase().includes(q) ||
          cred.username.toLowerCase().includes(q) ||
          cred.url.toLowerCase().includes(q) ||
          cred.notes.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
        return b.updatedAt - a.updatedAt;
      });
  }, [vault.credentials, deferredSearchQuery, activeCategory, favoritesOnly]);

  const selectedCredential = useMemo(
    () => vault.credentials.find((c) => c.id === selectedId) ?? null,
    [vault.credentials, selectedId]
  );

  const navItems = useMemo<{ id: ActiveTab; label: string; icon: React.ReactNode }[]>(
    () => [
      { id: 'vault', label: t.nav.vault, icon: <KeyRound className="w-5 h-5" /> },
      { id: 'backup', label: t.nav.backup, icon: <HardDriveDownload className="w-5 h-5" /> },
      { id: 'security', label: t.nav.security, icon: <Shield className="w-5 h-5" /> },
    ],
    [t.nav.vault, t.nav.backup, t.nav.security]
  );

  if (vault.stage === 'booting') {
    return (
      <div className="min-h-dvh bg-[#090B10] flex items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <VaultBrandMark className="w-12 h-12" />
          <p className="text-xs text-[#8B95A9]">{t.common.loadingVault}</p>
        </div>
      </div>
    );
  }

  let stageContent: React.ReactNode;

  if (vault.stage === 'storage-error') {
    stageContent = (
      <div className="min-h-dvh bg-[#090B10] text-[#F3F5F8] flex items-center justify-center p-6">
        <div
          role="alert"
          className="w-full max-w-md rounded-2xl bg-[#11151E] border border-[#232A3B] p-6 text-center space-y-5"
        >
          <div className="w-12 h-12 rounded-2xl bg-red-500/12 border border-red-500/30 text-red-400 flex items-center justify-center mx-auto">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <div className="space-y-1.5">
            <h1 className="text-base font-semibold text-[#F3F5F8]">{t.common.storageErrorTitle}</h1>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.common.storageErrorDesc}</p>
          </div>
          <button
            type="button"
            onClick={() => {
              void vault.retryBoot();
            }}
            className="w-full h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors"
          >
            <RefreshCw className="w-4 h-4" />
            <span>{t.common.storageErrorRetry}</span>
          </button>
        </div>
      </div>
    );
  } else if (vault.stage === 'onboarding') {
    stageContent = (
      <Suspense fallback={<div className="min-h-dvh bg-[#090B10]" />}>
        <OnboardingView
          biometricSupport={vault.biometricSupport}
          onCreateVault={handleCreateVault}
          onRestoreVault={handleRestoreVault}
        />
      </Suspense>
    );
  } else if (vault.stage === 'locked') {
    stageContent = (
      <LockScreen
        lockReason={vault.lockReason}
        biometricEnabled={vault.settings.biometricEnabled}
        biometricSupport={vault.biometricSupport}
        failedAttempts={vault.settings.failedAttempts}
        maxFailedAttempts={vault.settings.maxFailedAttempts}
        lockoutUntil={vault.settings.lockoutUntil}
        onUnlockWithPassword={handleUnlockWithPassword}
        onUnlockWithBiometric={handleUnlockWithBiometric}
        onResetVault={vault.resetVault}
      />
    );
  } else {
    stageContent = (
    <AutoLockProvider
      enabled={vault.stage === 'unlocked'}
      timeoutMinutes={vault.settings.autoLockMinutes}
      lockOnTabHide={vault.settings.lockOnTabHide}
      onLock={vault.lockVault}
    >
      <div className="min-h-dvh lg:h-dvh bg-[#090B10] text-[#F3F5F8] flex flex-col lg:flex-row lg:overflow-hidden">
        {/* Desktop Left Navigation Rail */}
        <aside className="hidden lg:flex lg:w-[248px] shrink-0 flex-col bg-[#0D1017] border-r border-[#1E2433] p-4">
          <div className="flex items-center gap-3 px-2 py-2">
            <VaultBrandMark className="w-9 h-9 shrink-0" />
            <div className="min-w-0">
              <span className="block text-sm font-bold tracking-tight text-[#F3F5F8] truncate">
                NullCask
              </span>
              <span className="block text-[11px] text-[#8B95A9]">{t.common.vaultSubtitle}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={openNewCredentialModal}
            className="mt-5 w-full h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] font-semibold text-sm flex items-center justify-center gap-2 transition-all active:scale-[0.98] whitespace-nowrap"
          >
            <Plus className="w-4 h-4" />
            <span>{t.nav.newItem}</span>
          </button>

          <nav className="mt-6 space-y-1 flex-1" aria-label={t.nav.mainNavAria}>
            {navItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full min-h-[44px] px-3.5 rounded-xl text-sm font-medium flex items-center gap-3 transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-[#171C28] text-[#F3F5F8] border border-[#232A3B]'
                      : 'text-[#8B95A9] hover:text-[#F3F5F8] hover:bg-[#11151E]'
                  }`}
                >
                  <span className={active ? 'text-emerald-400' : 'text-[#6B768C]'}>{item.icon}</span>
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="pt-4 border-t border-[#1E2433] space-y-3">
            <PWAInstallButton variant="compact" />
            <AutoLockCountdown variant="sidebar" />
            <button
              type="button"
              onClick={handleManualLock}
              className="w-full min-h-[44px] px-3.5 rounded-xl bg-[#11151E] hover:bg-[#171C28] border border-[#232A3B] text-xs font-semibold text-[#F3F5F8] flex items-center justify-center gap-2 transition-colors whitespace-nowrap"
            >
              <Lock className="w-4 h-4 text-emerald-400" />
              <span>{t.nav.lockNow}</span>
            </button>
          </div>
        </aside>

        {/* Mobile Compact Sticky Top App Bar (56px + safe-area top) */}
        <header className="lg:hidden sticky top-0 z-30 pt-safe bg-[#090B10]/92 backdrop-blur-md border-b border-[#1E2433]">
          <div className="h-14 px-4 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <VaultBrandMark className="w-8 h-8 shrink-0" />
              <span className="text-base font-bold tracking-tight text-[#F3F5F8] truncate whitespace-nowrap">
                {activeTab === 'vault'
                  ? 'NullCask'
                  : activeTab === 'backup'
                    ? t.nav.backup
                    : t.nav.security}
              </span>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <AutoLockCountdown variant="header" />
              <button
                type="button"
                onClick={handleManualLock}
                aria-label={t.nav.lockNow}
                className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[#C8D0DF] hover:text-emerald-400 hover:bg-[#11151E] transition-colors"
              >
                <Lock className="w-4 h-4" />
              </button>
            </div>
          </div>
        </header>

        {/* Main Content Workspace */}
        <main className="flex-1 flex flex-col lg:flex-row min-h-0 lg:overflow-hidden">
          {activeTab === 'vault' && (
            <>
              <div className="flex-1 lg:flex-none lg:w-[400px] xl:w-[430px] lg:border-r lg:border-[#1E2433] flex flex-col min-h-0 pb-24 lg:pb-0">
                <CredentialList
                  credentials={filteredCredentials}
                  totalCount={vault.credentials.length}
                  selectedId={selectedId}
                  searchQuery={searchQuery}
                  activeCategory={activeCategory}
                  favoritesOnly={favoritesOnly}
                  onSearchChange={setSearchQuery}
                  onCategoryChange={setActiveCategory}
                  onFavoritesToggle={handleToggleFavorites}
                  onSelect={handleSelectCredential}
                  onQuickCopyPassword={handleQuickCopyPassword}
                  onAddNew={openNewCredentialModal}
                />
              </div>

              {isDesktop && (
                <div className="hidden lg:flex flex-1 flex-col min-h-0 bg-[#0B0E15]">
                  {selectedCredential ? (
                    <div className="max-w-2xl w-full mx-auto h-full flex flex-col py-2">
                      <CredentialDetail
                        credential={selectedCredential}
                        onEdit={handleEditCredential}
                        onDelete={handleDeleteCredential}
                        onToggleFavorite={handleToggleFavorite}
                        onCopySensitive={copySensitive}
                      />
                    </div>
                  ) : (
                    <div className="flex-1 flex flex-col items-center justify-center text-center px-8 space-y-4">
                      <div className="w-14 h-14 rounded-2xl bg-[#11151E] border border-[#232A3B] flex items-center justify-center text-emerald-400">
                        <KeyRound className="w-6 h-6" />
                      </div>
                      <div className="space-y-1">
                        <h2 className="text-base font-semibold text-[#F3F5F8]">
                          {t.list.selectPromptTitle}
                        </h2>
                        <p className="text-xs text-[#8B95A9] max-w-sm leading-relaxed">
                          {t.list.selectPromptDesc}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={openNewCredentialModal}
                        className="min-h-[44px] px-5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-sm font-semibold inline-flex items-center gap-2 transition-colors whitespace-nowrap"
                      >
                        <Plus className="w-4 h-4" />
                        <span>{t.list.addCredentialBtn}</span>
                      </button>
                    </div>
                  )}
                </div>
              )}

              <button
                type="button"
                onClick={openNewCredentialModal}
                aria-label={t.nav.newItem}
                className="lg:hidden fixed right-4 bottom-[calc(5rem+env(safe-area-inset-bottom))] z-30 h-13 px-4 rounded-2xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] font-semibold text-sm shadow-xl shadow-black/40 flex items-center gap-2 active:scale-[0.97] transition-transform whitespace-nowrap"
              >
                <Plus className="w-5 h-5" />
                <span>{t.common.add}</span>
              </button>

              {!isDesktop && mobileDetailOpen && selectedCredential && (
                <div
                  ref={mobileDetailRef}
                  tabIndex={-1}
                  className="lg:hidden fixed inset-0 z-40 bg-black/70 backdrop-blur-sm flex items-end"
                  role="dialog"
                  aria-modal="true"
                  aria-label={selectedCredential.title}
                  onClick={closeMobileDetail}
                >
                  <div
                    className="w-full max-h-[88dvh] bg-[#0B0E15] border-t border-[#232A3B] rounded-t-3xl flex flex-col overflow-hidden pb-safe"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="pt-3 pb-1 flex justify-center">
                      <div className="w-10 h-1 rounded-full bg-[#313B52]" />
                    </div>
                    <CredentialDetail
                      credential={selectedCredential}
                      isSheet
                      onClose={closeMobileDetail}
                      onEdit={handleEditCredential}
                      onDelete={handleDeleteCredential}
                      onToggleFavorite={handleToggleFavorite}
                      onCopySensitive={copySensitive}
                    />
                  </div>
                </div>
              )}
            </>
          )}

          {activeTab === 'backup' && (
            <div className="flex-1 overflow-y-auto">
              <Suspense fallback={<div className="min-h-dvh bg-[#090B10]" />}>
                <BackupSyncView
                  encryptedBlob={vault.encryptedBlob}
                  credentialCount={vault.credentials.length}
                  lastBackupAt={vault.settings.lastBackupAt}
                  onBackupCompleted={vault.markBackupCompleted}
                  onImportCredentials={handleImportCredentials}
                />
              </Suspense>
            </div>
          )}

          {activeTab === 'security' && (
            <div className="flex-1 overflow-y-auto">
              <Suspense fallback={<div className="min-h-dvh bg-[#090B10]" />}>
                <SecuritySettingsView
                  settings={vault.settings}
                  biometricSupport={vault.biometricSupport}
                  onUpdateSettings={vault.updateSettings}
                  onEnableBiometric={vault.enableBiometric}
                  onDisableBiometric={vault.disableBiometric}
                  onChangeMasterPassword={vault.changeMasterPassword}
                  onLockNow={handleManualLock}
                  onResetVault={vault.resetVault}
                />
              </Suspense>
            </div>
          )}
        </main>

        {/* Mobile Fixed Bottom Tab Bar */}
        <nav
          aria-label={t.nav.bottomNavAria}
          className="lg:hidden fixed bottom-0 left-0 right-0 z-30 bg-[#0D1017]/95 backdrop-blur-md border-t border-[#1E2433] pb-safe"
        >
          <div className="grid grid-cols-3 h-16 items-center">
            {navItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => setActiveTab(item.id)}
                  className={`min-h-[48px] flex flex-col items-center justify-center gap-1 transition-colors ${
                    active ? 'text-emerald-400' : 'text-[#7C879C]'
                  }`}
                >
                  {item.icon}
                  <span className="text-[11px] font-medium tracking-tight whitespace-nowrap">
                    {item.label}
                  </span>
                </button>
              );
            })}
          </div>
        </nav>

        {editorOpen && (
          <Suspense fallback={null}>
            <CredentialEditorModal
              key={editingCredential?.id ?? 'new'}
              editingCredential={editingCredential}
              onClose={closeEditorModal}
              onSave={handleSaveCredential}
            />
          </Suspense>
        )}
      </div>
    </AutoLockProvider>
    );
  }

  return (
    <>
      {stageContent}
      <SecurityOverlays
        isOnline={isOnline}
        toastMessage={vault.stage === 'unlocked' ? toastMessage : null}
        pwaUpdateReady={needRefresh}
        onApplyPwaUpdate={handleApplyPwaUpdate}
        onDismissPwaUpdate={dismissUpdate}
      />
    </>
  );
}

export default function App() {
  const [clipboardClearSeconds, setClipboardClearSeconds] = useState<ClipboardClearSeconds>(
    DEFAULT_SECURITY_SETTINGS.clipboardClearSeconds
  );

  return (
    <ClipboardGuardProvider clearAfterSeconds={clipboardClearSeconds}>
      <AppContent onClipboardClearSecondsChange={setClipboardClearSeconds} />
    </ClipboardGuardProvider>
  );
}
