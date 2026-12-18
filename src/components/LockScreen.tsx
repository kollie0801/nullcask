import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Clock,
  Eye,
  EyeOff,
  Fingerprint,
  Lock,
  ShieldAlert,
  Unlock,
} from 'lucide-react';
import {
  VaultAuthError,
  type VaultAuthErrorDescriptor,
} from '../hooks/useVaultSession';
import { useI18n } from '../i18n';
import type { Translations } from '../i18n/types';
import { formatCountdown } from '../lib/format';
import type { BiometricSupportStatus } from '../lib/webauthn';
import type { LockReason, MaxFailedAttempts } from '../types/vault';
import { LanguageSwitcher } from './LanguageSwitcher';
import { VaultBrandMark } from './VaultBrandMark';

type LockScreenError =
  | { kind: 'empty' }
  | { kind: 'wrongPasswordFallback' }
  | { kind: 'biometricFallback' }
  | { kind: 'vaultAuth'; descriptor: VaultAuthErrorDescriptor }
  | { kind: 'raw'; message: string };

function resolveLockError(error: LockScreenError | null, t: Translations): string | null {
  if (!error) return null;
  switch (error.kind) {
    case 'empty':
      return t.lockScreen.errEmptyPassword;
    case 'wrongPasswordFallback':
      return t.lockScreen.errWrongPasswordFallback;
    case 'biometricFallback':
      return t.lockScreen.errBiometricFallback;
    case 'raw':
      return error.message;
    case 'vaultAuth': {
      const d = error.descriptor;
      switch (d.kind) {
        case 'noVault':
          return t.runtime.errNoVault;
        case 'lockedOutWait':
          return t.runtime.errLockedOutWait(formatCountdown(d.waitSeconds));
        case 'lockedOutTriggered': {
          const mins = Math.floor(d.durationMs / 60_000);
          const durationLabel =
            mins >= 1
              ? t.runtime.durationMinutes(mins)
              : t.runtime.durationSeconds(Math.round(d.durationMs / 1000));
          return t.runtime.errLockedOutTriggered(d.attempts, durationLabel);
        }
        case 'wrongWithRemaining':
          return t.runtime.errWrongWithRemaining(d.remaining);
        case 'lockedOutBiometric':
          return t.runtime.errLockedOutBiometric;
        case 'noBiometricRecord':
          return t.runtime.errNoBiometricRecord;
        case 'biometricNotVerified':
          return t.runtime.errBiometricNotVerified;
        case 'biometricKeyMismatch':
          return t.runtime.errBiometricKeyMismatch;
        default: {
          if ((d as { kind: string }).kind === 'decryptSystemError') {
            return t.runtime.errDecryptSystem;
          }
          return t.lockScreen.errWrongPasswordFallback;
        }
      }
    }
  }
}

interface LockScreenProps {
  lockReason: LockReason;
  biometricEnabled: boolean;
  biometricSupport: BiometricSupportStatus;
  failedAttempts: number;
  maxFailedAttempts: MaxFailedAttempts;
  lockoutUntil: number | null;
  onUnlockWithPassword: (password: string) => Promise<void>;
  onUnlockWithBiometric: () => Promise<void>;
  onResetVault: () => Promise<void>;
}

export const LockScreen: React.FC<LockScreenProps> = ({
  lockReason,
  biometricEnabled,
  biometricSupport,
  failedAttempts,
  maxFailedAttempts,
  lockoutUntil,
  onUnlockWithPassword,
  onUnlockWithBiometric,
  onResetVault,
}) => {
  const { t } = useI18n();
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [biometricBusy, setBiometricBusy] = useState(false);
  const [error, setError] = useState<LockScreenError | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [lockoutSecondsLeft, setLockoutSecondsLeft] = useState<number>(() =>
    lockoutUntil ? Math.max(0, Math.ceil((lockoutUntil - Date.now()) / 1000)) : 0
  );

  useEffect(() => {
    const clearLockoutError = () => {
      setError((prev) =>
        prev?.kind === 'vaultAuth' &&
        (prev.descriptor.kind === 'lockedOutTriggered' ||
          prev.descriptor.kind === 'lockedOutWait' ||
          prev.descriptor.kind === 'lockedOutBiometric')
          ? null
          : prev
      );
    };

    if (!lockoutUntil) {
      setLockoutSecondsLeft(0);
      clearLockoutError();
      return;
    }

    const updateRemaining = () => {
      const left = Math.max(0, Math.ceil((lockoutUntil - Date.now()) / 1000));
      setLockoutSecondsLeft(left);
      return left;
    };

    if (updateRemaining() <= 0) {
      clearLockoutError();
      return;
    }

    const timer = window.setInterval(() => {
      if (updateRemaining() <= 0) {
        window.clearInterval(timer);
        clearLockoutError();
      }
    }, 500);

    return () => window.clearInterval(timer);
  }, [lockoutUntil]);

  const isLockedOut = lockoutSecondsLeft > 0;

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isLockedOut) return;
    if (!password) {
      setError({ kind: 'empty' });
      return;
    }
    setError(null);
    setUnlocking(true);
    try {
      await onUnlockWithPassword(password);
      setPassword('');
    } catch (err) {
      setPassword('');
      if (err instanceof VaultAuthError) {
        setError({ kind: 'vaultAuth', descriptor: err.descriptor });
      } else if (err instanceof Error) {
        setError({ kind: 'raw', message: err.message });
      } else {
        setError({ kind: 'wrongPasswordFallback' });
      }
    } finally {
      setUnlocking(false);
    }
  };

  const handleBiometricClick = async () => {
    if (isLockedOut) return;
    setError(null);
    setBiometricBusy(true);
    try {
      await onUnlockWithBiometric();
    } catch (err) {
      if (err instanceof VaultAuthError) {
        setError({ kind: 'vaultAuth', descriptor: err.descriptor });
      } else if (err instanceof Error) {
        setError({ kind: 'raw', message: err.message });
      } else {
        setError({ kind: 'biometricFallback' });
      }
    } finally {
      setBiometricBusy(false);
    }
  };

  const handleConfirmReset = async () => {
    if (resetting) return;
    setResetting(true);
    try {
      await onResetVault();
    } finally {
      setResetting(false);
    }
  };

  const errorText = resolveLockError(error, t);
  const reasonText = lockReason ? t.lockScreen.reasons[lockReason] : t.lockScreen.reasons.initial;
  const remainingAttempts = Math.max(0, maxFailedAttempts - failedAttempts);

  return (
    <div className="min-h-dvh bg-[#090B10] text-[#F3F5F8] flex flex-col px-4 py-6">
      <div className="w-full max-w-md mx-auto flex justify-end mb-4">
        <LanguageSwitcher compact />
      </div>

      <div className="flex-1 flex flex-col justify-center items-center">
        <div className="w-full max-w-md space-y-6">
          <div className="flex flex-col items-center text-center space-y-3">
            <VaultBrandMark className="w-14 h-14" />
            <h1 className="text-2xl font-bold tracking-tight text-[#F3F5F8]">NullCask</h1>
          </div>

          <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-6 space-y-5">
            <div className="flex items-start gap-2.5 text-xs text-[#B2BCCE] leading-relaxed pb-4 border-b border-[#1E2433]">
              <Lock className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>{reasonText}</span>
            </div>

            {isLockedOut && (
              <div
                role="alert"
                className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 space-y-2"
              >
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2 text-amber-300 text-xs font-semibold">
                    <Clock className="w-4 h-4 shrink-0" />
                    <span>{t.lockScreen.lockoutTitle}</span>
                  </div>
                  <span className="text-base font-bold font-mono tabular-nums text-amber-300">
                    {formatCountdown(lockoutSecondsLeft)}
                  </span>
                </div>
                <p className="text-xs text-[#C8D0DF] leading-relaxed">
                  {t.lockScreen.lockoutDesc(failedAttempts)}
                </p>
              </div>
            )}

            {biometricEnabled && (
              <div className="space-y-2.5">
                <button
                  type="button"
                  onClick={handleBiometricClick}
                  disabled={isLockedOut || biometricBusy || unlocking}
                  className="w-full min-h-[56px] rounded-xl bg-emerald-500/12 hover:bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-semibold text-sm flex items-center justify-center gap-3 transition-all active:scale-[0.98] disabled:opacity-45"
                >
                  <Fingerprint className="w-5 h-5" />
                  <span>
                    {biometricBusy ? t.lockScreen.biometricPrompting : t.lockScreen.biometricUnlock}
                  </span>
                </button>
                {biometricSupport.inIframe && (
                  <p className="text-[11px] text-[#8B95A9] text-center leading-relaxed">
                    {t.lockScreen.iframeHint}
                  </p>
                )}
                <div className="flex items-center gap-3 pt-1">
                  <div className="h-px flex-1 bg-[#232A3B]" />
                  <span className="text-xs text-[#6B768C]">{t.lockScreen.orEnterPassword}</span>
                  <div className="h-px flex-1 bg-[#232A3B]" />
                </div>
              </div>
            )}

            <form onSubmit={handlePasswordSubmit} className="space-y-4">
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label htmlFor="unlock-password" className="text-xs font-medium text-[#8B95A9]">
                    {t.lockScreen.masterPasswordLabel}
                  </label>
                  {!isLockedOut && failedAttempts > 0 && (
                    <span className="text-[11px] font-mono tabular-nums text-amber-400">
                      {remainingAttempts > 0
                        ? t.lockScreen.remainingAttempts(remainingAttempts)
                        : t.lockScreen.nextFailExtendsLock}
                    </span>
                  )}
                </div>
                <div className="relative">
                  <input
                    id="unlock-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="current-password"
                    autoFocus={!biometricEnabled && !isLockedOut}
                    disabled={isLockedOut}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      isLockedOut ? t.lockScreen.placeholderLocked : t.lockScreen.placeholderNormal
                    }
                    className="w-full h-12 rounded-xl bg-[#090B10] border border-[#232A3B] pl-4 pr-12 text-sm font-mono text-[#F3F5F8] placeholder:font-sans placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none disabled:opacity-50"
                  />
                  <button
                    type="button"
                    disabled={isLockedOut}
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={
                      showPassword ? t.common.hidePasswordAria : t.common.showPasswordAria
                    }
                    className="absolute right-1 top-1/2 -translate-y-1/2 min-w-[44px] min-h-[44px] flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8] disabled:opacity-40"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {errorText && !isLockedOut && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-300 leading-relaxed"
                >
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
                  <span>{errorText}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={isLockedOut || unlocking || biometricBusy}
                className="w-full h-12 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-45 text-[#04140D] font-semibold text-sm flex items-center justify-center gap-2 transition-all active:scale-[0.98] whitespace-nowrap"
              >
                <Unlock className="w-4 h-4" />
                {isLockedOut
                  ? t.lockScreen.lockedBtn(formatCountdown(lockoutSecondsLeft))
                  : unlocking
                    ? t.lockScreen.unlockingBtn
                    : t.lockScreen.unlockBtn}
              </button>
            </form>
          </div>

          <div className="text-center">
            {!confirmReset ? (
              <button
                type="button"
                onClick={() => setConfirmReset(true)}
                className="min-h-[44px] px-3 text-xs text-[#6B768C] hover:text-[#B2BCCE] transition-colors"
              >
                {t.lockScreen.forgotPasswordBtn}
              </button>
            ) : (
              <div
                role="alert"
                className="bg-[#11151E] border border-red-500/30 rounded-xl p-4 space-y-3 text-left"
              >
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <p className="text-xs text-[#C8D0DF] leading-relaxed">
                    {t.lockScreen.resetWarning}
                  </p>
                </div>
                <div className="flex items-center justify-end gap-2">
                  <button
                    type="button"
                    disabled={resetting}
                    onClick={() => setConfirmReset(false)}
                    className="min-h-[40px] px-4 py-2 rounded-lg text-xs font-medium text-[#C8D0DF] hover:bg-[#171C28] disabled:opacity-50 whitespace-nowrap"
                  >
                    {t.common.cancel}
                  </button>
                  <button
                    type="button"
                    disabled={resetting}
                    onClick={() => void handleConfirmReset()}
                    className="min-h-[40px] px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-xs font-semibold text-white whitespace-nowrap"
                  >
                    {t.lockScreen.confirmResetBtn}
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
