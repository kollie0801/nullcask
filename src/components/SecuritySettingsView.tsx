import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ClipboardCheck,
  Clock,
  Fingerprint,
  Globe,
  KeyRound,
  Lock,
  ShieldAlert,
  Smartphone,
} from 'lucide-react';
import { useI18n } from '../i18n';
import { evaluatePasswordStrength } from '../lib/crypto';
import type { BiometricSupportStatus } from '../lib/webauthn';
import type {
  AutoLockMinutes,
  ClipboardClearSeconds,
  MaxFailedAttempts,
  SecuritySettings,
} from '../types/vault';
import { LanguageSwitcher } from './LanguageSwitcher';
import { PWAInstallButton } from './PWAInstallButton';

interface SecuritySettingsViewProps {
  settings: SecuritySettings;
  biometricSupport: BiometricSupportStatus;
  onUpdateSettings: (partial: Partial<SecuritySettings>) => Promise<void>;
  onEnableBiometric: (masterPassword: string) => Promise<void>;
  onDisableBiometric: () => Promise<void>;
  onChangeMasterPassword: (currentPassword: string, newPassword: string) => Promise<void>;
  onLockNow: () => void;
  onResetVault: () => Promise<void>;
}

const AUTO_LOCK_VALUES: AutoLockMinutes[] = [1, 3, 5, 15];
const CLIPBOARD_VALUES: ClipboardClearSeconds[] = [15, 30, 60];
const MAX_FAILED_VALUES: MaxFailedAttempts[] = [3, 5, 10];

export const SecuritySettingsView: React.FC<SecuritySettingsViewProps> = React.memo(({
  settings,
  biometricSupport,
  onUpdateSettings,
  onEnableBiometric,
  onDisableBiometric,
  onChangeMasterPassword,
  onLockNow,
  onResetVault,
}) => {
  const { t } = useI18n();
  const [biometricBusy, setBiometricBusy] = useState(false);
  const [showBiometricVerify, setShowBiometricVerify] = useState(false);
  const [biometricPwd, setBiometricPwd] = useState('');
  const [biometricMessage, setBiometricMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(
    null
  );

  const [showChangePassword, setShowChangePassword] = useState(false);
  const [currentPwd, setCurrentPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');
  const [confirmNewPwd, setConfirmNewPwd] = useState('');
  const [pwdBusy, setPwdBusy] = useState(false);
  const [pwdMessage, setPwdMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);

  const newStrength = useMemo(() => evaluatePasswordStrength(newPwd), [newPwd]);

  const handleBiometricAction = async () => {
    setBiometricMessage(null);
    if (settings.biometricEnabled) {
      setBiometricBusy(true);
      try {
        await onDisableBiometric();
        setShowBiometricVerify(false);
        setBiometricPwd('');
        setBiometricMessage({ type: 'ok', text: t.settings.biometricDisabledMsg });
      } catch (err) {
        setBiometricMessage({
          type: 'err',
          text: err instanceof Error ? err.message : t.settings.biometricFailedMsg,
        });
      } finally {
        setBiometricBusy(false);
      }
      return;
    }

    if (showBiometricVerify) {
      setShowBiometricVerify(false);
      setBiometricPwd('');
    } else {
      setShowBiometricVerify(true);
    }
  };

  const handleConfirmEnableBiometric = async (e: React.FormEvent) => {
    e.preventDefault();
    setBiometricMessage(null);
    if (!biometricPwd) {
      setBiometricMessage({ type: 'err', text: t.settings.errBiometricPwdRequired });
      return;
    }

    setBiometricBusy(true);
    try {
      await onEnableBiometric(biometricPwd);
      setBiometricPwd('');
      setShowBiometricVerify(false);
      setBiometricMessage({ type: 'ok', text: t.settings.biometricEnabledMsg });
    } catch (err) {
      setBiometricPwd('');
      setBiometricMessage({
        type: 'err',
        text: err instanceof Error ? err.message : t.settings.biometricFailedMsg,
      });
    } finally {
      setBiometricBusy(false);
    }
  };

  const handleChangePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwdMessage(null);

    if (!currentPwd) {
      setPwdMessage({ type: 'err', text: t.settings.errCurrentPwdRequired });
      return;
    }
    if (newPwd.length < 8) {
      setPwdMessage({ type: 'err', text: t.settings.errNewPwdMinLength });
      return;
    }
    if (newPwd !== confirmNewPwd) {
      setPwdMessage({ type: 'err', text: t.settings.errNewPwdMismatch });
      return;
    }

    setPwdBusy(true);
    try {
      await onChangeMasterPassword(currentPwd, newPwd);
      setCurrentPwd('');
      setNewPwd('');
      setConfirmNewPwd('');
      setShowChangePassword(false);
      setPwdMessage({ type: 'ok', text: t.settings.changePwdSuccess });
    } catch (err) {
      setCurrentPwd('');
      setNewPwd('');
      setConfirmNewPwd('');
      setPwdMessage({
        type: 'err',
        text: err instanceof Error ? err.message : t.settings.errChangePwdFailed,
      });
    } finally {
      setPwdBusy(false);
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

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-6 space-y-6 pb-28 lg:pb-10">
      <div className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-xl font-bold text-[#F3F5F8]">{t.settings.pageTitle}</h1>
          <p className="text-xs text-[#8B95A9]">{t.settings.pageDesc}</p>
        </div>
        <button
          type="button"
          onClick={onLockNow}
          className="min-h-[42px] px-4 rounded-xl bg-[#171C28] hover:bg-[#202738] border border-[#313B52] text-xs font-semibold text-[#F3F5F8] flex items-center gap-2 whitespace-nowrap shrink-0"
        >
          <Lock className="w-3.5 h-3.5 text-emerald-400" />
          <span>{t.nav.lockNowShort}</span>
        </button>
      </div>

      {/* Interface Language */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#171C28] border border-[#232A3B] text-emerald-400 flex items-center justify-center shrink-0">
            <Globe className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[#F3F5F8]">{t.settings.languageTitle}</h2>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.settings.languageDesc}</p>
          </div>
        </div>
        <LanguageSwitcher />
      </section>

      {/* Fingerprint / Biometric Unlock */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/12 text-emerald-400 flex items-center justify-center shrink-0">
              <Fingerprint className="w-5 h-5" />
            </div>
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-[#F3F5F8]">{t.settings.biometricTitle}</h2>
              <p className="text-xs text-[#8B95A9] leading-relaxed">
                {t.webauthn[biometricSupport.reasonKey]}
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={biometricBusy || (!biometricSupport.supported && !settings.biometricEnabled)}
            onClick={() => void handleBiometricAction()}
            className={`min-h-[42px] px-4 rounded-xl text-xs font-semibold transition-colors whitespace-nowrap shrink-0 disabled:opacity-45 ${
              settings.biometricEnabled
                ? 'bg-[#171C28] hover:bg-red-500/15 border border-[#313B52] hover:border-red-500/40 text-[#F3F5F8] hover:text-red-300'
                : showBiometricVerify
                  ? 'bg-[#171C28] hover:bg-[#202738] border border-[#232A3B] text-[#F3F5F8]'
                  : 'bg-emerald-500 hover:bg-emerald-400 text-[#04140D]'
            }`}
          >
            {biometricBusy
              ? t.settings.biometricBusyBtn
              : settings.biometricEnabled
                ? t.settings.biometricDisableBtn
                : showBiometricVerify
                  ? t.common.cancel
                  : t.settings.biometricEnableBtn}
          </button>
        </div>

        {showBiometricVerify && !settings.biometricEnabled && (
          <form
            onSubmit={handleConfirmEnableBiometric}
            className="space-y-3 pt-3 border-t border-[#1E2433]"
          >
            <div>
              <label htmlFor="biometric-master-pwd" className="block text-xs text-[#8B95A9] mb-1">
                {t.settings.biometricPwdLabel}
              </label>
              <input
                id="biometric-master-pwd"
                type="password"
                autoComplete="current-password"
                value={biometricPwd}
                onChange={(e) => setBiometricPwd(e.target.value)}
                placeholder={t.settings.biometricPwdPlaceholder}
                className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm font-mono text-[#F3F5F8] placeholder:font-sans placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={biometricBusy}
                onClick={() => {
                  setShowBiometricVerify(false);
                  setBiometricPwd('');
                  setBiometricMessage(null);
                }}
                className="min-h-[40px] px-4 rounded-xl text-xs font-medium text-[#C8D0DF] hover:bg-[#171C28] disabled:opacity-50"
              >
                {t.common.cancel}
              </button>
              <button
                type="submit"
                disabled={biometricBusy}
                className="min-h-[40px] px-4 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-[#04140D] text-xs font-semibold whitespace-nowrap"
              >
                {biometricBusy ? t.settings.biometricBusyBtn : t.settings.biometricPwdConfirmBtn}
              </button>
            </div>
          </form>
        )}

        {biometricMessage && (
          <div
            role={biometricMessage.type === 'err' ? 'alert' : 'status'}
            className={`p-3 rounded-xl text-xs border ${
              biometricMessage.type === 'ok'
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-red-500/10 border-red-500/30 text-red-300'
            }`}
          >
            {biometricMessage.text}
          </div>
        )}
      </section>

      {/* Idle Auto-Lock */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#171C28] border border-[#232A3B] text-amber-400 flex items-center justify-center shrink-0">
            <Clock className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[#F3F5F8]">{t.settings.autoLockTitle}</h2>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.settings.autoLockDesc}</p>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {AUTO_LOCK_VALUES.map((mins) => {
            const active = settings.autoLockMinutes === mins;
            return (
              <button
                key={mins}
                type="button"
                aria-pressed={active}
                onClick={() => void onUpdateSettings({ autoLockMinutes: mins })}
                className={`min-h-[44px] rounded-xl text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-emerald-500 text-[#04140D] font-semibold'
                    : 'bg-[#090B10] border border-[#232A3B] text-[#8B95A9] hover:text-[#F3F5F8]'
                }`}
              >
                {t.settings.minutesOption(mins)}
              </button>
            );
          })}
        </div>

        <label className="flex items-center justify-between gap-4 pt-3 border-t border-[#1E2433] cursor-pointer">
          <div>
            <span className="block text-xs font-medium text-[#F3F5F8]">
              {t.settings.lockOnHideTitle}
            </span>
            <span className="block text-[11px] text-[#8B95A9] mt-0.5">
              {t.settings.lockOnHideDesc}
            </span>
          </div>
          <input
            type="checkbox"
            checked={settings.lockOnTabHide}
            onChange={(e) => void onUpdateSettings({ lockOnTabHide: e.target.checked })}
            className="w-5 h-5 accent-emerald-500 shrink-0"
          />
        </label>
      </section>

      {/* Clipboard Auto-Clear */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#171C28] border border-[#232A3B] text-emerald-400 flex items-center justify-center shrink-0">
            <ClipboardCheck className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[#F3F5F8]">{t.settings.clipboardTitle}</h2>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.settings.clipboardDesc}</p>
          </div>
        </div>

        <div className="grid grid-cols-3 gap-2">
          {CLIPBOARD_VALUES.map((secs) => {
            const active = settings.clipboardClearSeconds === secs;
            return (
              <button
                key={secs}
                type="button"
                aria-pressed={active}
                onClick={() => void onUpdateSettings({ clipboardClearSeconds: secs })}
                className={`min-h-[44px] rounded-xl text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-emerald-500 text-[#04140D] font-semibold'
                    : 'bg-[#090B10] border border-[#232A3B] text-[#8B95A9] hover:text-[#F3F5F8]'
                }`}
              >
                {t.settings.secondsOption(secs)}
              </button>
            );
          })}
        </div>
      </section>

      {/* Brute-Force Lockout Protection */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#171C28] border border-[#232A3B] text-red-400 flex items-center justify-center shrink-0">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[#F3F5F8]">{t.settings.lockoutTitle}</h2>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.settings.lockoutDesc}</p>
          </div>
        </div>

        <div className="grid grid-cols-3 gap-2">
          {MAX_FAILED_VALUES.map((count) => {
            const active = settings.maxFailedAttempts === count;
            return (
              <button
                key={count}
                type="button"
                aria-pressed={active}
                onClick={() => void onUpdateSettings({ maxFailedAttempts: count })}
                className={`min-h-[44px] px-2 rounded-xl text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-emerald-500 text-[#04140D] font-semibold'
                    : 'bg-[#090B10] border border-[#232A3B] text-[#8B95A9] hover:text-[#F3F5F8]'
                }`}
              >
                {t.settings.maxFailedOption(count)}
              </button>
            );
          })}
        </div>
      </section>

      {/* Android PWA Installation */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#171C28] border border-[#232A3B] text-[#C8D0DF] flex items-center justify-center shrink-0">
            <Smartphone className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[#F3F5F8]">{t.settings.pwaTitle}</h2>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.settings.pwaDesc}</p>
          </div>
        </div>
        <PWAInstallButton variant="panel" />
      </section>

      {/* Master Password Change */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-[#171C28] border border-[#232A3B] text-[#C8D0DF] flex items-center justify-center shrink-0">
              <KeyRound className="w-5 h-5" />
            </div>
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-[#F3F5F8]">{t.settings.changePwdTitle}</h2>
              <p className="text-xs text-[#8B95A9]">{t.settings.changePwdDesc}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              if (showChangePassword) {
                setCurrentPwd('');
                setNewPwd('');
                setConfirmNewPwd('');
              }
              setShowChangePassword(!showChangePassword);
              setPwdMessage(null);
            }}
            className="min-h-[40px] px-4 rounded-xl bg-[#171C28] hover:bg-[#202738] border border-[#232A3B] text-xs font-medium text-[#F3F5F8] whitespace-nowrap shrink-0"
          >
            {showChangePassword ? t.settings.changePwdCollapseBtn : t.settings.changePwdOpenBtn}
          </button>
        </div>

        {pwdMessage && (
          <div
            role={pwdMessage.type === 'err' ? 'alert' : 'status'}
            className={`p-3 rounded-xl text-xs border ${
              pwdMessage.type === 'ok'
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-red-500/10 border-red-500/30 text-red-300'
            }`}
          >
            {pwdMessage.text}
          </div>
        )}

        {showChangePassword && (
          <form onSubmit={handleChangePasswordSubmit} className="space-y-3 pt-2 border-t border-[#1E2433]">
            <div>
              <label htmlFor="cur-pwd" className="block text-xs text-[#8B95A9] mb-1">
                {t.settings.currentPwdLabel}
              </label>
              <input
                id="cur-pwd"
                type="password"
                autoComplete="current-password"
                value={currentPwd}
                onChange={(e) => setCurrentPwd(e.target.value)}
                className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm font-mono text-[#F3F5F8] focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="new-pwd" className="block text-xs text-[#8B95A9] mb-1">
                {t.settings.newPwdLabel}
              </label>
              <input
                id="new-pwd"
                type="password"
                autoComplete="new-password"
                value={newPwd}
                onChange={(e) => setNewPwd(e.target.value)}
                className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm font-mono text-[#F3F5F8] focus:border-emerald-500 focus:outline-none"
              />
              {newPwd.length > 0 && (
                <div className="flex items-center justify-between text-xs mt-1.5">
                  <span className={newStrength.textClass}>{t.strength[newStrength.key]}</span>
                  <span className="font-mono tabular-nums text-[#8B95A9]">
                    {t.strength.bits(newStrength.entropyBits)}
                  </span>
                </div>
              )}
            </div>
            <div>
              <label htmlFor="confirm-new-pwd" className="block text-xs text-[#8B95A9] mb-1">
                {t.settings.confirmNewPwdLabel}
              </label>
              <input
                id="confirm-new-pwd"
                type="password"
                autoComplete="new-password"
                value={confirmNewPwd}
                onChange={(e) => setConfirmNewPwd(e.target.value)}
                className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm font-mono text-[#F3F5F8] focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={pwdBusy}
              className="w-full h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-[#04140D] text-sm font-semibold"
            >
              {pwdBusy ? t.settings.changePwdBusyBtn : t.settings.changePwdSubmitBtn}
            </button>
          </form>
        )}
      </section>

      {/* Danger zone: Reset local vault */}
      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-red-300">{t.settings.resetTitle}</h2>
            <p className="text-xs text-[#8B95A9] mt-0.5">{t.settings.resetDesc}</p>
          </div>
          {!confirmReset && (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="min-h-[40px] px-4 rounded-xl border border-red-500/35 text-xs font-medium text-red-300 hover:bg-red-500/10 whitespace-nowrap shrink-0"
            >
              {t.settings.resetBtn}
            </button>
          )}
        </div>

        {confirmReset && (
          <div
            role="alert"
            className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 space-y-3"
          >
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              <p className="text-xs text-red-200 leading-relaxed">{t.settings.resetConfirmDesc}</p>
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={resetting}
                onClick={() => setConfirmReset(false)}
                className="min-h-[40px] px-4 rounded-lg text-xs text-[#C8D0DF] hover:bg-[#171C28] disabled:opacity-50"
              >
                {t.common.cancel}
              </button>
              <button
                type="button"
                disabled={resetting}
                onClick={() => void handleConfirmReset()}
                className="min-h-[40px] px-4 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-xs font-semibold text-white"
              >
                {t.settings.resetConfirmBtn}
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
});
