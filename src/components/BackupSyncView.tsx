import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileUp,
  HardDriveDownload,
  Share2,
  ShieldCheck,
} from 'lucide-react';
import { useI18n } from '../i18n';
import {
  BackupParseError,
  computeVaultFingerprint,
  decryptBlobWithPassword,
  parseVaultBackupFile,
} from '../lib/crypto';
import { formatDateTime } from '../lib/format';
import {
  BACKUP_FILE_ACCEPT,
  type EncryptedVaultBlob,
  type VaultCredential,
} from '../types/vault';

interface BackupSyncViewProps {
  encryptedBlob: EncryptedVaultBlob | null;
  credentialCount: number;
  lastBackupAt: number | null;
  onBackupCompleted: () => Promise<void>;
  onImportCredentials: (
    incoming: VaultCredential[],
    mode: 'merge' | 'replace'
  ) => Promise<{ added: number; updated: number }>;
}

export const BackupSyncView: React.FC<BackupSyncViewProps> = React.memo(({
  encryptedBlob,
  credentialCount,
  lastBackupAt,
  onBackupCompleted,
  onImportCredentials,
}) => {
  const { t, locale } = useI18n();
  const [fingerprint, setFingerprint] = useState<string>('');
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [canNativeShare, setCanNativeShare] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [importBlob, setImportBlob] = useState<EncryptedVaultBlob | null>(null);
  const [importFileName, setImportFileName] = useState('');
  const [importPassword, setImportPassword] = useState('');
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge');
  const [confirmReplace, setConfirmReplace] = useState(false);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importSuccess, setImportSuccess] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    if (encryptedBlob) {
      void computeVaultFingerprint(encryptedBlob.kdf.salt, encryptedBlob.updatedAt).then((fp) => {
        if (active) setFingerprint(fp);
      });
    }
    return () => {
      active = false;
    };
  }, [encryptedBlob]);

  useEffect(() => {
    try {
      const sampleFile = new File(['{}'], 'test.npvault', { type: 'application/json' });
      setCanNativeShare(
        typeof navigator !== 'undefined' &&
          typeof navigator.share === 'function' &&
          typeof navigator.canShare === 'function' &&
          navigator.canShare({ files: [sampleFile] })
      );
    } catch {
      setCanNativeShare(false);
    }
  }, []);

  const buildBackupFile = (): File | null => {
    if (!encryptedBlob) return null;
    const now = new Date();
    const yyyy = String(now.getFullYear());
    const mm = String(now.getMonth() + 1).padStart(2, '0');
    const dd = String(now.getDate()).padStart(2, '0');
    const dateStamp = `${yyyy}${mm}${dd}`;
    const fileName = `nullcask-backup-${dateStamp}.npvault`;
    const json = JSON.stringify(encryptedBlob, null, 2);
    return new File([json], fileName, { type: 'application/json' });
  };

  const handleDownloadBackup = async () => {
    const file = buildBackupFile();
    if (!file) return;

    const url = URL.createObjectURL(file);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);

    await onBackupCompleted();
    setExportMessage(t.backup.exportSuccess(file.name));
  };

  const handleShareBackup = async () => {
    const file = buildBackupFile();
    if (!file || !navigator.share) return;

    try {
      await navigator.share({
        title: t.backup.shareTitle,
        text: t.backup.shareText,
        files: [file],
      });
      await onBackupCompleted();
      setExportMessage(t.backup.shareSuccess);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setExportMessage(t.backup.shareFallback);
    }
  };

  const handleSelectImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setImportError(null);
    setImportSuccess(null);
    setConfirmReplace(false);
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    try {
      const parsed = await parseVaultBackupFile(file);
      setImportBlob(parsed);
      setImportFileName(file.name);
    } catch (err) {
      setImportBlob(null);
      setImportFileName('');
      if (err instanceof BackupParseError) {
        if (err.code === 'fileTooLarge') {
          setImportError(t.backup.errFileTooLarge);
        } else if (err.code === 'invalidFormat') {
          setImportError(t.backup.errInvalidFile);
        } else {
          setImportError(t.backup.errReadFile);
        }
      } else {
        setImportError(t.backup.errReadFile);
      }
    }
  };

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setImportError(null);
    setImportSuccess(null);

    if (!importBlob) {
      setImportError(t.backup.errSelectFileFirst);
      return;
    }
    if (!importPassword) {
      setImportError(t.backup.errEnterPassword);
      return;
    }

    if (importMode === 'replace' && !confirmReplace) {
      setConfirmReplace(true);
      return;
    }

    setImporting(true);
    try {
      const { payload } = await decryptBlobWithPassword(importBlob, importPassword);
      const result = await onImportCredentials(payload.credentials, importMode);
      setImportPassword('');
      setImportBlob(null);
      setImportFileName('');
      setConfirmReplace(false);
      if (fileInputRef.current) fileInputRef.current.value = '';

      if (importMode === 'replace') {
        setImportSuccess(t.backup.importReplaceSuccess(payload.credentials.length));
      } else {
        setImportSuccess(t.backup.importMergeSuccess(result.added, result.updated));
      }
    } catch {
      setImportPassword('');
      setConfirmReplace(false);
      setImportError(t.backup.errDecryptFailed);
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-6 space-y-6 pb-28 lg:pb-10">
      <div className="space-y-1">
        <h1 className="text-xl font-bold text-[#F3F5F8]">{t.backup.pageTitle}</h1>
        <p className="text-xs text-[#8B95A9] leading-relaxed">{t.backup.pageDesc}</p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-4">
          <span className="text-xs text-[#8B95A9]">{t.backup.statCount}</span>
          <p className="text-2xl font-bold font-mono tabular-nums text-[#F3F5F8] mt-1">
            {credentialCount}
          </p>
        </div>
        <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-4">
          <span className="text-xs text-[#8B95A9]">{t.backup.statLastBackup}</span>
          <p className="text-sm font-semibold font-mono tabular-nums text-[#F3F5F8] mt-2">
            {formatDateTime(lastBackupAt, locale, t.backup.neverBackedUp)}
          </p>
        </div>
        <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-4">
          <span className="text-xs text-[#8B95A9]">{t.backup.statFingerprint}</span>
          <p className="text-sm font-semibold font-mono tabular-nums text-emerald-400 mt-2">
            {fingerprint || t.backup.calculating}
          </p>
        </div>
      </div>

      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 sm:p-6 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/12 text-emerald-400 flex items-center justify-center shrink-0">
            <HardDriveDownload className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-[#F3F5F8]">{t.backup.exportTitle}</h2>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.backup.exportDesc}</p>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-3 pt-1">
          <button
            type="button"
            onClick={() => void handleDownloadBackup()}
            className="flex-1 min-h-[46px] px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-sm font-semibold flex items-center justify-center gap-2 transition-all active:scale-[0.98] whitespace-nowrap"
          >
            <Download className="w-4 h-4" />
            <span>{t.backup.downloadBtn}</span>
          </button>

          {canNativeShare && (
            <button
              type="button"
              onClick={() => void handleShareBackup()}
              className="flex-1 min-h-[46px] px-4 py-2.5 rounded-xl bg-[#171C28] hover:bg-[#202738] border border-[#313B52] text-[#F3F5F8] text-sm font-medium flex items-center justify-center gap-2 transition-colors whitespace-nowrap"
            >
              <Share2 className="w-4 h-4 text-emerald-400" />
              <span>{t.backup.shareBtn}</span>
            </button>
          )}
        </div>

        {exportMessage && (
          <div className="flex items-center gap-2 text-xs text-emerald-300 pt-1">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{exportMessage}</span>
          </div>
        )}
      </section>

      <section className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-5 sm:p-6 space-y-5">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#171C28] border border-[#232A3B] text-[#C8D0DF] flex items-center justify-center shrink-0">
            <FileUp className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-[#F3F5F8]">{t.backup.importTitle}</h2>
            <p className="text-xs text-[#8B95A9] leading-relaxed">{t.backup.importDesc}</p>
          </div>
        </div>

        <form onSubmit={handleImportSubmit} className="space-y-4">
          <input
            ref={fileInputRef}
            type="file"
            accept={BACKUP_FILE_ACCEPT}
            onChange={handleSelectImportFile}
            className="hidden"
          />

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="w-full min-h-[76px] rounded-xl bg-[#090B10] border border-dashed border-[#313B52] hover:border-emerald-500/60 px-4 py-4 flex flex-col items-center justify-center gap-1.5 transition-colors"
          >
            <span className="text-sm font-medium text-[#F3F5F8]">
              {importFileName || t.backup.selectFilePrompt}
            </span>
            {importBlob ? (
              <span className="text-xs font-mono tabular-nums text-emerald-400">
                {t.backup.importVerifiedMeta(
                  importBlob.itemCount,
                  formatDateTime(importBlob.updatedAt, locale, t.format.never)
                )}
              </span>
            ) : (
              <span className="text-xs text-[#6B768C]">{t.backup.importFormatHint}</span>
            )}
          </button>

          {importBlob && (
            <>
              <div>
                <label
                  htmlFor="import-password"
                  className="block text-xs font-medium text-[#8B95A9] mb-1.5"
                >
                  {t.backup.backupPasswordLabel}
                </label>
                <input
                  id="import-password"
                  type="password"
                  autoComplete="off"
                  value={importPassword}
                  onChange={(e) => setImportPassword(e.target.value)}
                  placeholder={t.backup.backupPasswordPlaceholder}
                  className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm font-mono text-[#F3F5F8] placeholder:font-sans placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <div>
                <span className="block text-xs font-medium text-[#8B95A9] mb-1.5">
                  {t.backup.importModeLabel}
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    type="button"
                    aria-pressed={importMode === 'merge'}
                    onClick={() => {
                      setImportMode('merge');
                      setConfirmReplace(false);
                    }}
                    className={`min-h-[44px] px-3.5 py-2.5 rounded-xl border text-left transition-colors ${
                      importMode === 'merge'
                        ? 'bg-emerald-500/12 border-emerald-500/50 text-[#F3F5F8]'
                        : 'bg-[#090B10] border-[#232A3B] text-[#8B95A9]'
                    }`}
                  >
                    <span className="block text-xs font-semibold">{t.backup.mergeTitle}</span>
                    <span className="block text-[11px] text-[#8B95A9] mt-0.5">
                      {t.backup.mergeDesc}
                    </span>
                  </button>
                  <button
                    type="button"
                    aria-pressed={importMode === 'replace'}
                    onClick={() => {
                      setImportMode('replace');
                      setConfirmReplace(false);
                    }}
                    className={`min-h-[44px] px-3.5 py-2.5 rounded-xl border text-left transition-colors ${
                      importMode === 'replace'
                        ? 'bg-amber-500/12 border-amber-500/50 text-[#F3F5F8]'
                        : 'bg-[#090B10] border-[#232A3B] text-[#8B95A9]'
                    }`}
                  >
                    <span className="block text-xs font-semibold">{t.backup.replaceTitle}</span>
                    <span className="block text-[11px] text-[#8B95A9] mt-0.5">
                      {t.backup.replaceDesc}
                    </span>
                  </button>
                </div>
              </div>

              {confirmReplace && importMode === 'replace' ? (
                <div
                  role="alert"
                  className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/35 space-y-3"
                >
                  <div className="flex items-start gap-2.5">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <div className="space-y-1">
                      <p className="text-xs font-semibold text-amber-200">
                        {t.backup.replaceConfirmTitle}
                      </p>
                      <p className="text-xs text-[#C8D0DF] leading-relaxed">
                        {t.backup.replaceConfirmDesc}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      disabled={importing}
                      onClick={() => setConfirmReplace(false)}
                      className="min-h-[40px] px-4 rounded-xl text-xs font-medium text-[#C8D0DF] hover:bg-[#171C28] disabled:opacity-50"
                    >
                      {t.common.cancel}
                    </button>
                    <button
                      type="submit"
                      disabled={importing}
                      className="min-h-[40px] px-4 rounded-xl bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-[#1F1302] text-xs font-semibold transition-colors whitespace-nowrap"
                    >
                      {importing ? t.backup.importingBtn : t.backup.replaceConfirmBtn}
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  type="submit"
                  disabled={importing}
                  className="w-full h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-[#04140D] text-sm font-semibold flex items-center justify-center gap-2 transition-colors"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>{importing ? t.backup.importingBtn : t.backup.importSubmitBtn}</span>
                </button>
              )}
            </>
          )}

          {importError && (
            <div
              role="alert"
              className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-300"
            >
              {importError}
            </div>
          )}

          {importSuccess && (
            <div
              role="status"
              className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300"
            >
              {importSuccess}
            </div>
          )}
        </form>
      </section>
    </div>
  );
});
