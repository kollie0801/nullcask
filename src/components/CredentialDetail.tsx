import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Pencil,
  Shield,
  Star,
  Trash2,
  X,
} from 'lucide-react';
import { useI18n } from '../i18n';
import { evaluatePasswordStrength } from '../lib/crypto';
import { extractDomain, formatDateTime, safeExternalUrl } from '../lib/format';
import { CATEGORY_META, type VaultCredential } from '../types/vault';
import { CategoryIcon } from './VaultBrandMark';

interface CredentialDetailProps {
  credential: VaultCredential;
  isSheet?: boolean;
  onClose?: () => void;
  onEdit: (cred: VaultCredential) => void;
  onDelete: (id: string) => void | Promise<void>;
  onToggleFavorite: (id: string) => void;
  onCopySensitive: (value: string, label: string) => Promise<boolean>;
}

const HighlightedPassword: React.FC<{ value: string }> = React.memo(({ value }) => (
  <span className="font-mono text-[15px] tracking-wider break-all select-all leading-relaxed">
    {Array.from(value).map((char, idx) => {
      let colorClass = 'text-[#F3F5F8]';
      if (/[0-9]/.test(char)) colorClass = 'text-emerald-400';
      else if (/[^a-zA-Z0-9]/.test(char)) colorClass = 'text-amber-400';
      return (
        <span key={idx} className={colorClass}>
          {char}
        </span>
      );
    })}
  </span>
));

export const CredentialDetail: React.FC<CredentialDetailProps> = React.memo(({
  credential,
  isSheet = false,
  onClose,
  onEdit,
  onDelete,
  onToggleFavorite,
  onCopySensitive,
}) => {
  const { t, locale } = useI18n();
  const [revealed, setRevealed] = useState(false);
  const [copiedField, setCopiedField] = useState<'username' | 'password' | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const copiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setRevealed(false);
    setConfirmDelete(false);
    setDeleting(false);
    setCopiedField(null);
    if (copiedTimerRef.current !== null) {
      window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = null;
    }
  }, [credential.id]);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const meta = CATEGORY_META[credential.category];
  const strength = useMemo(
    () => evaluatePasswordStrength(credential.password),
    [credential.password]
  );
  const externalHref = safeExternalUrl(credential.url);
  const domain = extractDomain(credential.url);

  const handleCopy = async (field: 'username' | 'password', value: string, label: string) => {
    const ok = await onCopySensitive(value, label);
    if (ok) {
      setCopiedField(field);
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
      copiedTimerRef.current = window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
        copiedTimerRef.current = null;
      }, 1600);
    }
  };

  const handleConfirmDelete = async () => {
    if (deleting) return;
    setDeleting(true);
    try {
      await onDelete(credential.id);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-4 border-b border-[#1E2433]">
        <div className="flex items-center gap-3.5 min-w-0">
          <div
            className={`w-12 h-12 rounded-2xl flex items-center justify-center shrink-0 ${meta.surfaceBg} ${meta.accentText}`}
          >
            <CategoryIcon category={credential.category} className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-lg font-bold text-[#F3F5F8] truncate">{credential.title}</h2>
            <div className="flex items-center gap-1.5 text-xs text-[#8B95A9] mt-0.5">
              <span>{t.categories[credential.category]}</span>
              {domain && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="truncate">{domain}</span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            onClick={() => onToggleFavorite(credential.id)}
            aria-label={credential.favorite ? t.detail.removeFavoriteAria : t.detail.addFavoriteAria}
            aria-pressed={credential.favorite}
            className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[#8B95A9] hover:text-amber-400 hover:bg-[#171C28] transition-colors"
          >
            <Star
              className={`w-5 h-5 ${credential.favorite ? 'text-amber-400 fill-amber-400' : ''}`}
            />
          </button>
          <button
            type="button"
            onClick={() => onEdit(credential)}
            aria-label={t.detail.editAria}
            className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8] hover:bg-[#171C28] transition-colors"
          >
            <Pencil className="w-4 h-4" />
          </button>
          {isSheet && onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label={t.detail.closeAria}
              className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8] hover:bg-[#171C28] transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto px-5 py-5 space-y-5">
        <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-4 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#8B95A9]">{t.detail.usernameLabel}</span>
            <button
              type="button"
              onClick={() =>
                void handleCopy(
                  'username',
                  credential.username,
                  t.runtime.copiedUsernameSuffix(credential.title)
                )
              }
              className="inline-flex items-center gap-1.5 min-h-[36px] px-3 rounded-lg bg-[#171C28] hover:bg-[#202738] text-xs font-medium text-[#F3F5F8] transition-colors whitespace-nowrap"
            >
              {copiedField === 'username' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-400">{t.common.copied}</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5 text-[#8B95A9]" />
                  <span>{t.detail.copyUsername}</span>
                </>
              )}
            </button>
          </div>
          <p className="text-[15px] font-medium text-[#F3F5F8] break-all select-all">
            {credential.username}
          </p>
        </div>

        <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-[#8B95A9]">{t.detail.passwordLabel}</span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                aria-pressed={revealed}
                onClick={() => setRevealed((prev) => !prev)}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 rounded-lg bg-[#171C28] hover:bg-[#202738] text-xs font-medium text-[#C8D0DF] transition-colors whitespace-nowrap"
              >
                {revealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                <span>{revealed ? t.detail.mask : t.detail.reveal}</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  void handleCopy(
                    'password',
                    credential.password,
                    t.runtime.copiedPasswordSuffix(credential.title)
                  )
                }
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-xs font-semibold text-[#04140D] transition-colors whitespace-nowrap"
              >
                {copiedField === 'password' ? (
                  <>
                    <Check className="w-3.5 h-3.5" />
                    <span>{t.common.copied}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>{t.detail.copyPassword}</span>
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="min-h-[36px] flex items-center">
            {revealed ? (
              <HighlightedPassword value={credential.password} />
            ) : (
              <span className="font-mono text-lg tracking-[0.22em] text-[#C8D0DF] select-none">
                {'•'.repeat(Math.min(Math.max(credential.password.length, 10), 20))}
              </span>
            )}
          </div>

          {revealed && (
            <div className="text-[11px] text-[#6B768C] flex items-center gap-3 pt-1">
              <span>{t.detail.charLegendLabel}</span>
              <span className="text-[#F3F5F8]">{t.detail.charLetters}</span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-400">{t.detail.charNumbers}</span>
              <span aria-hidden="true">·</span>
              <span className="text-amber-400">{t.detail.charSymbols}</span>
            </div>
          )}

          <div className="pt-2.5 border-t border-[#1E2433] flex items-center justify-between text-xs">
            <div className="flex items-center gap-2">
              <Shield className="w-3.5 h-3.5 text-[#8B95A9]" />
              <span className={strength.textClass}>{t.strength[strength.key]}</span>
            </div>
            <span className="font-mono tabular-nums text-[#8B95A9]">
              {t.strength.charsAndBits(credential.password.length, strength.entropyBits)}
            </span>
          </div>
        </div>

        {externalHref && (
          <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-4 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <span className="block text-xs font-medium text-[#8B95A9]">{t.detail.urlLabel}</span>
              <p className="text-sm text-[#C8D0DF] truncate mt-1">{credential.url}</p>
            </div>
            <a
              href={externalHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 min-h-[40px] px-3.5 rounded-xl bg-[#171C28] hover:bg-[#202738] text-xs font-medium text-[#F3F5F8] shrink-0 whitespace-nowrap transition-colors"
            >
              <span>{t.detail.openSite}</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        )}

        {credential.notes.trim() && (
          <div className="bg-[#11151E] border border-[#232A3B] rounded-2xl p-4 space-y-2">
            <span className="block text-xs font-medium text-[#8B95A9]">{t.detail.notesLabel}</span>
            <p className="text-sm text-[#C8D0DF] whitespace-pre-wrap leading-relaxed break-words">
              {credential.notes}
            </p>
          </div>
        )}

        <div className="text-xs text-[#6B768C] flex flex-wrap items-center gap-2 px-1">
          <span>{t.detail.updatedAt(formatDateTime(credential.updatedAt, locale, t.format.never))}</span>
          <span aria-hidden="true">·</span>
          <span>{t.detail.createdAt(formatDateTime(credential.createdAt, locale, t.format.never))}</span>
        </div>

        <div className="pt-2 border-t border-[#1E2433]">
          {!confirmDelete ? (
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              className="w-full min-h-[44px] rounded-xl border border-[#232A3B] hover:border-red-500/40 hover:bg-red-500/10 text-xs font-medium text-[#8B95A9] hover:text-red-300 flex items-center justify-center gap-2 transition-colors"
            >
              <Trash2 className="w-4 h-4" />
              <span>{t.detail.deleteBtn}</span>
            </button>
          ) : (
            <div
              role="alert"
              className="p-4 rounded-2xl bg-red-500/10 border border-red-500/30 space-y-3"
            >
              <p className="text-xs text-red-200 leading-relaxed">
                {t.detail.deleteConfirmText(credential.title)}
              </p>
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  disabled={deleting}
                  onClick={() => setConfirmDelete(false)}
                  className="min-h-[40px] px-4 rounded-xl text-xs font-medium text-[#C8D0DF] hover:bg-[#171C28] disabled:opacity-50"
                >
                  {t.common.cancel}
                </button>
                <button
                  type="button"
                  disabled={deleting}
                  onClick={() => void handleConfirmDelete()}
                  className="min-h-[40px] px-4 rounded-xl bg-red-600 hover:bg-red-500 disabled:opacity-50 text-xs font-semibold text-white"
                >
                  {t.detail.confirmDeleteBtn}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
});
