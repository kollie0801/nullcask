import React, { useMemo, useRef, useState } from 'react';
import { Eye, EyeOff, FileUp, Fingerprint, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { useI18n } from '../i18n';
import {
  BackupParseError,
  decryptBlobWithPassword,
  evaluatePasswordStrength,
  parseVaultBackupFile,
} from '../lib/crypto';
import type { BiometricSupportStatus } from '../lib/webauthn';
import {
  BACKUP_FILE_ACCEPT,
  type EncryptedVaultBlob,
  type VaultCredential,
} from '../types/vault';
import { LanguageSwitcher } from './LanguageSwitcher';
import { VaultBrandMark } from './VaultBrandMark';

interface OnboardingViewProps {
  biometricSupport: BiometricSupportStatus;
  onCreateVault: (options: {
    masterPassword: string;
    seedSamples: boolean;
    enableBiometric: boolean;
  }) => Promise<void>;
  onRestoreVault: (
    blob: EncryptedVaultBlob,
    credentials: VaultCredential[],
    key: CryptoKey
  ) => Promise<void>;
}

export const OnboardingView: React.FC<OnboardingViewProps> = ({
  biometricSupport,
  onCreateVault,
  onRestoreVault,
}) => {
  const { t } = useI18n();
  const [mode, setMode] = useState<'create' | 'restore'>('create');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [seedSamples, setSeedSamples] = useState(false);
  const [enableBiometric, setEnableBiometric] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedFileName, setSelectedFileName] = useState<string>('');
  const [parsedBlob, setParsedBlob] = useState<EncryptedVaultBlob | null>(null);
  const [restorePassword, setRestorePassword] = useState('');

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  const handleSwitchMode = (nextMode: 'create' | 'restore') => {
    if (nextMode === mode) return;
    setMode(nextMode);
    setPassword('');
    setConfirmPassword('');
    setRestorePassword('');
    setShowPassword(false);
    setError(null);
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (password.length < 8) {
      setError(t.onboarding.errMinLength);
      return;
    }
    if (password !== confirmPassword) {
      setError(t.onboarding.errMismatch);
      return;
    }

    setSubmitting(true);
    try {
      await onCreateVault({
        masterPassword: password,
        seedSamples,
        enableBiometric: biometricSupport.supported && enableBiometric,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : t.onboarding.errCreateFailed);
    } finally {
      setSubmitting(false);
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setError(null);
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    try {
      const parsed = await parseVaultBackupFile(file);
      setParsedBlob(parsed);
      setSelectedFileName(file.name);
    } catch (err) {
      setParsedBlob(null);
      setSelectedFileName('');
      if (err instanceof BackupParseError) {
        if (err.code === 'fileTooLarge') {
          setError(t.onboarding.errFileTooLarge);
        } else if (err.code === 'invalidFormat') {
          setError(t.onboarding.errInvalidBackup);
        } else {
          setError(t.onboarding.errReadBackup);
        }
      } else {
        setError(t.onboarding.errReadBackup);
      }
    }
  };

  const handleRestoreSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!parsedBlob) {
      setError(t.onboarding.errSelectBackupFirst);
      return;
    }
    if (!restorePassword) {
      setError(t.onboarding.errEnterBackupPassword);
      return;
    }

    setSubmitting(true);
    try {
      const { payload, key } = await decryptBlobWithPassword(parsedBlob, restorePassword);
      await onRestoreVault(parsedBlob, payload.credentials, key);
    } catch {
      setRestorePassword('');
      setError(t.onboarding.errRestoreDecryptFailed);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-dvh bg-[#090B10] text-[#F3F5F8] flex flex-col px-4 py-6 sm:px-6 lg:px-10">
      <div className="w-full max-w-5xl mx-auto flex justify-end mb-6">
        <LanguageSwitcher compact />
      </div>

      <div className="flex-1 flex flex-col justify-center">
        <div className="w-full max-w-5xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
          {/* Left narrative column */}
          <section className="lg:col-span-6 space-y-6">
            <div className="flex items-center gap-3">
              <VaultBrandMark className="w-11 h-11 shrink-0" />
              <div>
                <h1 className="text-xl font-semibold tracking-tight text-[#F3F5F8]">NullCask</h1>
                <p className="text-xs text-[#8B95A9]">{t.onboarding.tagline}</p>
              </div>
            </div>

            <div className="space-y-3">
              <h2 className="text-3xl sm:text-4xl font-bold tracking-tight text-[#F3F5F8] [text-wrap:balance] leading-tight">
                {t.onboarding.heroTitle}
              </h2>
              <p className="text-[15px] leading-relaxed text-[#8B95A9] max-w-lg">
                {t.onboarding.heroDesc}
              </p>
            </div>

            <div className="pt-2 space-y-4 border-t border-[#232A3B] max-w-lg">
              <div className="flex items-start gap-3.5">
                <div className="w-9 h-9 rounded-xl bg-[#11151E] border border-[#232A3B] flex items-center justify-center shrink-0 text-emerald-400">
                  <ShieldCheck className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-[#F3F5F8]">
                    {t.onboarding.feature1Title}
                  </h3>
                  <p className="text-xs text-[#8B95A9] mt-0.5 leading-relaxed">
                    {t.onboarding.feature1Desc}
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-3.5">
                <div className="w-9 h-9 rounded-xl bg-[#11151E] border border-[#232A3B] flex items-center justify-center shrink-0 text-emerald-400">
                  <Fingerprint className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-[#F3F5F8]">
                    {t.onboarding.feature2Title}
                  </h3>
                  <p className="text-xs text-[#8B95A9] mt-0.5 leading-relaxed">
                    {t.onboarding.feature2Desc}
                  </p>
                </div>
              </div>
            </div>
          </section>

          {/* Right setup card */}
          <section className="lg:col-span-6">
            <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-6 sm:p-8">
              <div className="flex items-center gap-1 p-1 bg-[#090B10] border border-[#232A3B] rounded-xl mb-6">
                <button
                  type="button"
                  aria-pressed={mode === 'create'}
                  onClick={() => handleSwitchMode('create')}
                  className={`flex-1 min-h-[44px] px-4 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                    mode === 'create'
                      ? 'bg-[#171C28] text-[#F3F5F8] border border-[#313B52]'
                      : 'text-[#8B95A9] hover:text-[#F3F5F8]'
                  }`}
                >
                  {t.onboarding.tabCreate}
                </button>
                <button
                  type="button"
                  aria-pressed={mode === 'restore'}
                  onClick={() => handleSwitchMode('restore')}
                  className={`flex-1 min-h-[44px] px-4 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                    mode === 'restore'
                      ? 'bg-[#171C28] text-[#F3F5F8] border border-[#313B52]'
                      : 'text-[#8B95A9] hover:text-[#F3F5F8]'
                  }`}
                >
                  {t.onboarding.tabRestore}
                </button>
              </div>

              {mode === 'create' ? (
                <form onSubmit={handleCreateSubmit} className="space-y-5">
                  <div>
                    <label
                      htmlFor="master-password"
                      className="block text-sm font-medium text-[#F3F5F8] mb-2"
                    >
                      {t.onboarding.masterPasswordLabel}
                    </label>
                    <div className="relative">
                      <input
                        id="master-password"
                        type={showPassword ? 'text' : 'password'}
                        autoComplete="new-password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder={t.onboarding.masterPasswordPlaceholder}
                        className="w-full h-12 rounded-xl bg-[#090B10] border border-[#232A3B] pl-4 pr-12 text-sm font-mono text-[#F3F5F8] placeholder:font-sans placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((prev) => !prev)}
                        aria-label={
                          showPassword
                            ? t.common.hidePasswordAria
                            : t.common.showPasswordAria
                        }
                        className="absolute right-1 top-1/2 -translate-y-1/2 min-w-[44px] min-h-[44px] flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8]"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>

                    <div className="mt-2.5 space-y-1.5">
                      <div className="grid grid-cols-4 gap-1.5">
                        {[1, 2, 3, 4].map((step) => (
                          <div
                            key={step}
                            className={`h-1.5 rounded-full transition-colors ${
                              strength.score >= step ? strength.barClass : 'bg-[#232A3B]'
                            }`}
                          />
                        ))}
                      </div>
                      <div className="flex items-center justify-between text-xs">
                        <span className={strength.textClass}>{t.strength[strength.key]}</span>
                        {password.length > 0 && (
                          <span className="font-mono tabular-nums text-[#8B95A9]">
                            {t.strength.bits(strength.entropyBits)}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="confirm-master-password"
                      className="block text-sm font-medium text-[#F3F5F8] mb-2"
                    >
                      {t.onboarding.confirmPasswordLabel}
                    </label>
                    <input
                      id="confirm-master-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder={t.onboarding.confirmPasswordPlaceholder}
                      className="w-full h-12 rounded-xl bg-[#090B10] border border-[#232A3B] px-4 text-sm font-mono text-[#F3F5F8] placeholder:font-sans placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
                    />
                  </div>

                  <div className="space-y-3 pt-1">
                    {biometricSupport.supported && (
                      <label className="flex items-start gap-3 cursor-pointer p-3 rounded-xl bg-[#090B10] border border-[#232A3B] hover:border-[#313B52] transition-colors">
                        <input
                          type="checkbox"
                          checked={enableBiometric}
                          onChange={(e) => setEnableBiometric(e.target.checked)}
                          className="mt-0.5 w-4 h-4 accent-emerald-500 rounded"
                        />
                        <span className="text-xs leading-relaxed text-[#C8D0DF]">
                          {t.onboarding.enableBiometricOption}
                        </span>
                      </label>
                    )}

                    <label className="flex items-start gap-3 cursor-pointer p-3 rounded-xl bg-[#090B10] border border-[#232A3B] hover:border-[#313B52] transition-colors">
                      <input
                        type="checkbox"
                        checked={seedSamples}
                        onChange={(e) => setSeedSamples(e.target.checked)}
                        className="mt-0.5 w-4 h-4 accent-emerald-500 rounded"
                      />
                      <span className="text-xs leading-relaxed text-[#8B95A9]">
                        {t.onboarding.seedSamplesOption}
                      </span>
                    </label>
                  </div>

                  <p className="text-xs text-amber-400/90 leading-relaxed">
                    {t.onboarding.zeroKnowledgeWarning}
                  </p>

                  {error && (
                    <div
                      role="alert"
                      className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-300"
                    >
                      {error}
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full h-12 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-[#04140D] font-semibold text-sm flex items-center justify-center gap-2 transition-all active:scale-[0.98] whitespace-nowrap"
                  >
                    <Lock className="w-4 h-4" />
                    {submitting ? t.onboarding.submittingCreate : t.onboarding.submitCreate}
                  </button>
                </form>
              ) : (
                <form onSubmit={handleRestoreSubmit} className="space-y-5">
                  <div>
                    <span
                      id="onboarding-backup-label"
                      className="block text-sm font-medium text-[#F3F5F8] mb-2"
                    >
                      {t.onboarding.selectBackupLabel}
                    </span>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept={BACKUP_FILE_ACCEPT}
                      onChange={handleFileChange}
                      className="hidden"
                    />
                    <button
                      type="button"
                      aria-labelledby="onboarding-backup-label"
                      onClick={() => fileInputRef.current?.click()}
                      className="w-full min-h-[88px] rounded-xl bg-[#090B10] border border-dashed border-[#313B52] hover:border-emerald-500/70 px-4 py-5 flex flex-col items-center justify-center gap-2 text-center transition-colors"
                    >
                      <FileUp className="w-5 h-5 text-emerald-400" />
                      <span className="text-sm font-medium text-[#F3F5F8]">
                        {selectedFileName || t.onboarding.selectBackupPlaceholder}
                      </span>
                      {parsedBlob ? (
                        <span className="text-xs text-[#8B95A9] font-mono tabular-nums">
                          {t.onboarding.backupVerifiedMeta(parsedBlob.itemCount)}
                        </span>
                      ) : (
                        <span className="text-xs text-[#8B95A9]">
                          {t.onboarding.backupFormatHint}
                        </span>
                      )}
                    </button>
                  </div>

                  <div>
                    <label
                      htmlFor="restore-password"
                      className="block text-sm font-medium text-[#F3F5F8] mb-2"
                    >
                      {t.onboarding.restorePasswordLabel}
                    </label>
                    <input
                      id="restore-password"
                      type="password"
                      autoComplete="off"
                      value={restorePassword}
                      onChange={(e) => setRestorePassword(e.target.value)}
                      placeholder={t.onboarding.restorePasswordPlaceholder}
                      className="w-full h-12 rounded-xl bg-[#090B10] border border-[#232A3B] px-4 text-sm font-mono text-[#F3F5F8] placeholder:font-sans placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
                    />
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-300"
                    >
                      {error}
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={submitting || !parsedBlob}
                    className="w-full h-12 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-[#04140D] font-semibold text-sm flex items-center justify-center gap-2 transition-all active:scale-[0.98] whitespace-nowrap"
                  >
                    <KeyRound className="w-4 h-4" />
                    {submitting ? t.onboarding.submittingRestore : t.onboarding.submitRestore}
                  </button>
                </form>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
