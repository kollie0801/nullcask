import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Dices, Eye, EyeOff, RefreshCw, Star, X } from 'lucide-react';
import { useModalBehavior } from '../hooks/useModalBehavior';
import { useI18n } from '../i18n';
import {
  evaluatePasswordStrength,
  generateStrongPassword,
  type PasswordGeneratorOptions,
} from '../lib/crypto';
import {
  ALL_CATEGORIES,
  type CredentialCategory,
  type CredentialInput,
  type VaultCredential,
} from '../types/vault';

interface CredentialEditorModalProps {
  open: boolean;
  editingCredential: VaultCredential | null;
  onClose: () => void;
  onSave: (data: CredentialInput) => Promise<void>;
}

export const CredentialEditorModal: React.FC<CredentialEditorModalProps> = ({
  open,
  editingCredential,
  onClose,
  onSave,
}) => {
  const { t } = useI18n();
  const [title, setTitle] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [url, setUrl] = useState('');
  const [category, setCategory] = useState<CredentialCategory>('other');
  const [notes, setNotes] = useState('');
  const [favorite, setFavorite] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);
  const [genOpts, setGenOpts] = useState<PasswordGeneratorOptions>({
    length: 18,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const modalRef = useRef<HTMLDivElement | null>(null);
  const titleInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) {
      setTitle('');
      setUsername('');
      setPassword('');
      setUrl('');
      setCategory('other');
      setNotes('');
      setFavorite(false);
      setShowPassword(false);
      setShowGenerator(false);
      setError(null);
      return;
    }
    if (editingCredential) {
      setTitle(editingCredential.title);
      setUsername(editingCredential.username);
      setPassword(editingCredential.password);
      setUrl(editingCredential.url);
      setCategory(editingCredential.category);
      setNotes(editingCredential.notes);
      setFavorite(editingCredential.favorite);
    } else {
      setTitle('');
      setUsername('');
      setPassword('');
      setUrl('');
      setCategory('other');
      setNotes('');
      setFavorite(false);
    }
    setShowPassword(false);
    setShowGenerator(false);
    setError(null);
  }, [open, editingCredential]);

  useModalBehavior(open, onClose, modalRef);

  useEffect(() => {
    if (open) {
      titleInputRef.current?.focus();
    }
  }, [open]);

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  if (!open) return null;

  const handleGenerate = (nextOpts?: PasswordGeneratorOptions) => {
    const opts = nextOpts ?? genOpts;
    setPassword(generateStrongPassword(opts));
    setShowPassword(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!title.trim()) {
      setError(t.editor.errTitleRequired);
      return;
    }
    if (!username.trim()) {
      setError(t.editor.errUsernameRequired);
      return;
    }
    if (!password) {
      setError(t.editor.errPasswordRequired);
      return;
    }

    setSaving(true);
    try {
      await onSave({
        id: editingCredential?.id,
        title: title.trim(),
        username: username.trim(),
        password,
        url: url.trim(),
        category,
        notes: notes.trim(),
        favorite,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t.editor.errSaveFailed);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      ref={modalRef}
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/70 backdrop-blur-sm sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="editor-modal-title"
      onClick={onClose}
    >
      <div
        className="w-full sm:max-w-lg max-h-[92dvh] bg-[#11151E] border-t sm:border border-[#232A3B] rounded-t-3xl sm:rounded-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sm:hidden pt-3 pb-1 flex justify-center">
          <div className="w-10 h-1 rounded-full bg-[#313B52]" />
        </div>

        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#1E2433]">
          <h2 id="editor-modal-title" className="text-base font-semibold text-[#F3F5F8]">
            {editingCredential ? t.editor.editTitle : t.editor.createTitle}
          </h2>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setFavorite((prev) => !prev)}
              aria-label={favorite ? t.detail.removeFavoriteAria : t.detail.addFavoriteAria}
              className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[#8B95A9] hover:text-amber-400"
            >
              <Star className={`w-5 h-5 ${favorite ? 'text-amber-400 fill-amber-400' : ''}`} />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label={t.common.close}
              className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8]"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 overflow-y-auto px-5 py-5 space-y-4">
          <div>
            <label htmlFor="cred-title" className="block text-xs font-medium text-[#8B95A9] mb-1.5">
              {t.editor.titleLabel}
            </label>
            <input
              ref={titleInputRef}
              id="cred-title"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={t.editor.titlePlaceholder}
              className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm text-[#F3F5F8] placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <span className="block text-xs font-medium text-[#8B95A9] mb-1.5">
              {t.editor.categoryLabel}
            </span>
            <div className="flex flex-wrap gap-1.5">
              {ALL_CATEGORIES.map((cat) => {
                const active = category === cat;
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategory(cat)}
                    className={`min-h-[38px] px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-emerald-500 text-[#04140D] font-semibold'
                        : 'bg-[#090B10] text-[#8B95A9] border border-[#232A3B] hover:text-[#F3F5F8]'
                    }`}
                  >
                    {t.categories[cat]}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label
              htmlFor="cred-username"
              className="block text-xs font-medium text-[#8B95A9] mb-1.5"
            >
              {t.editor.usernameLabel}
            </label>
            <input
              id="cred-username"
              type="text"
              autoComplete="off"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={t.editor.usernamePlaceholder}
              className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm text-[#F3F5F8] placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label htmlFor="cred-password" className="text-xs font-medium text-[#8B95A9]">
                {t.editor.passwordLabel}
              </label>
              <button
                type="button"
                onClick={() => {
                  if (!showGenerator && !password) {
                    handleGenerate();
                  }
                  setShowGenerator((prev) => !prev);
                }}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:text-emerald-300"
              >
                <Dices className="w-3.5 h-3.5" />
                <span>{showGenerator ? t.editor.hideGenerator : t.editor.generatePassword}</span>
              </button>
            </div>
            <div className="relative">
              <input
                id="cred-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t.editor.passwordPlaceholder}
                className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] pl-3.5 pr-12 text-sm font-mono text-[#F3F5F8] placeholder:font-sans placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={
                  showPassword ? t.common.hidePasswordAria : t.common.showPasswordAria
                }
                className="absolute right-0.5 top-1/2 -translate-y-1/2 min-w-[44px] min-h-[44px] flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8]"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>

            {password.length > 0 && (
              <div className="mt-2 flex items-center justify-between text-xs">
                <span className={strength.textClass}>{t.strength[strength.key]}</span>
                <span className="font-mono tabular-nums text-[#8B95A9]">
                  {t.strength.charsAndBits(password.length, strength.entropyBits)}
                </span>
              </div>
            )}

            {showGenerator && (
              <div className="mt-3 p-3.5 rounded-xl bg-[#090B10] border border-[#232A3B] space-y-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-[#C8D0DF]">{t.editor.passwordLength}</span>
                  <span className="font-mono tabular-nums text-emerald-400 font-semibold">
                    {t.editor.charsUnit(genOpts.length)}
                  </span>
                </div>
                <input
                  type="range"
                  min={12}
                  max={32}
                  value={genOpts.length}
                  onChange={(e) => {
                    const next = { ...genOpts, length: Number(e.target.value) };
                    setGenOpts(next);
                    handleGenerate(next);
                  }}
                  className="w-full accent-emerald-500"
                />
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                  {(
                    [
                      ['uppercase', t.editor.optUppercase],
                      ['lowercase', t.editor.optLowercase],
                      ['numbers', t.editor.optNumbers],
                      ['symbols', t.editor.optSymbols],
                    ] as const
                  ).map(([key, label]) => (
                    <label
                      key={key}
                      className="flex items-center gap-2 cursor-pointer text-[#C8D0DF]"
                    >
                      <input
                        type="checkbox"
                        checked={genOpts[key]}
                        onChange={(e) => {
                          const next = { ...genOpts, [key]: e.target.checked };
                          if (
                            !next.uppercase &&
                            !next.lowercase &&
                            !next.numbers &&
                            !next.symbols
                          ) {
                            return;
                          }
                          setGenOpts(next);
                          handleGenerate(next);
                        }}
                        className="accent-emerald-500"
                      />
                      <span>{label}</span>
                    </label>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => handleGenerate()}
                  className="w-full min-h-[38px] rounded-lg bg-[#171C28] hover:bg-[#202738] text-xs font-medium text-[#F3F5F8] flex items-center justify-center gap-1.5 transition-colors"
                >
                  <RefreshCw className="w-3.5 h-3.5 text-emerald-400" />
                  <span>{t.editor.regenerateBtn}</span>
                </button>
              </div>
            )}
          </div>

          <div>
            <label htmlFor="cred-url" className="block text-xs font-medium text-[#8B95A9] mb-1.5">
              {t.editor.urlLabel}
            </label>
            <input
              id="cred-url"
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={t.editor.urlPlaceholder}
              className="w-full h-11 rounded-xl bg-[#090B10] border border-[#232A3B] px-3.5 text-sm text-[#F3F5F8] placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="cred-notes" className="block text-xs font-medium text-[#8B95A9] mb-1.5">
              {t.editor.notesLabel}
            </label>
            <textarea
              id="cred-notes"
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={t.editor.notesPlaceholder}
              className="w-full rounded-xl bg-[#090B10] border border-[#232A3B] p-3.5 text-sm text-[#F3F5F8] placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none resize-none"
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

          <div className="pt-2 pb-safe flex items-center gap-3">
            <button
              type="button"
              onClick={onClose}
              className="flex-1 h-12 rounded-xl bg-[#171C28] hover:bg-[#202738] text-sm font-medium text-[#C8D0DF] transition-colors whitespace-nowrap"
            >
              {t.common.cancel}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="flex-1 h-12 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-sm font-semibold text-[#04140D] transition-all active:scale-[0.98] whitespace-nowrap"
            >
              {saving ? t.editor.savingBtn : t.editor.saveBtn}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
