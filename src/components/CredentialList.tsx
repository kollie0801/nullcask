import React from 'react';
import { ChevronRight, Copy, Plus, Search, Star, X } from 'lucide-react';
import { useI18n } from '../i18n';
import { formatRelativeTime } from '../lib/format';
import {
  ALL_CATEGORIES,
  CATEGORY_META,
  type CredentialCategory,
  type VaultCredential,
} from '../types/vault';
import { CategoryIcon } from './VaultBrandMark';

interface CredentialListProps {
  credentials: VaultCredential[];
  totalCount: number;
  selectedId: string | null;
  searchQuery: string;
  activeCategory: CredentialCategory | 'all';
  favoritesOnly: boolean;
  onSearchChange: (q: string) => void;
  onCategoryChange: (cat: CredentialCategory | 'all') => void;
  onFavoritesToggle: () => void;
  onSelect: (id: string) => void;
  onQuickCopyPassword: (cred: VaultCredential) => void;
  onAddNew: () => void;
}

export const CredentialList: React.FC<CredentialListProps> = React.memo(({
  credentials,
  totalCount,
  selectedId,
  searchQuery,
  activeCategory,
  favoritesOnly,
  onSearchChange,
  onCategoryChange,
  onFavoritesToggle,
  onSelect,
  onQuickCopyPassword,
  onAddNew,
}) => {
  const { t, locale } = useI18n();
  const hasFilters = Boolean(searchQuery.trim() || activeCategory !== 'all' || favoritesOnly);

  return (
    <div className="flex flex-col h-full">
      {/* Search + filter controls */}
      <div className="px-4 pt-3 pb-3 space-y-3 border-b border-[#1E2433] bg-[#090B10]/95">
        <div className="flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#6B768C] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              inputMode="search"
              enterKeyHint="search"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder={t.list.searchPlaceholder}
              aria-label={t.list.searchAria}
              className="w-full h-11 rounded-xl bg-[#11151E] border border-[#232A3B] pl-10 pr-10 text-sm text-[#F3F5F8] placeholder:text-[#616C82] focus:border-emerald-500 focus:outline-none"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => onSearchChange('')}
                aria-label={t.list.clearSearchAria}
                className="absolute right-0.5 top-1/2 -translate-y-1/2 min-w-[40px] min-h-[40px] flex items-center justify-center text-[#8B95A9] hover:text-[#F3F5F8]"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>

          <button
            type="button"
            onClick={onFavoritesToggle}
            aria-label={favoritesOnly ? t.list.showAllAria : t.list.favoritesOnlyAria}
            aria-pressed={favoritesOnly}
            className={`min-w-[44px] min-h-[44px] rounded-xl border flex items-center justify-center transition-colors shrink-0 ${
              favoritesOnly
                ? 'bg-amber-500/15 border-amber-500/40 text-amber-400'
                : 'bg-[#11151E] border-[#232A3B] text-[#8B95A9] hover:text-[#F3F5F8]'
            }`}
          >
            <Star className={`w-4 h-4 ${favoritesOnly ? 'fill-amber-400' : ''}`} />
          </button>
        </div>

        {/* Interactive segmented category filter bar */}
        <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar pb-0.5">
          <button
            type="button"
            aria-pressed={activeCategory === 'all'}
            onClick={() => onCategoryChange('all')}
            className={`min-h-[38px] px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              activeCategory === 'all'
                ? 'bg-emerald-500 text-[#04140D] font-semibold'
                : 'bg-[#11151E] text-[#8B95A9] hover:text-[#F3F5F8] border border-[#232A3B]'
            }`}
          >
            {t.list.allCategory(totalCount)}
          </button>
          {ALL_CATEGORIES.map((cat) => {
            const active = activeCategory === cat;
            return (
              <button
                key={cat}
                type="button"
                aria-pressed={active}
                onClick={() => onCategoryChange(cat)}
                className={`min-h-[38px] px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-emerald-500 text-[#04140D] font-semibold'
                    : 'bg-[#11151E] text-[#8B95A9] hover:text-[#F3F5F8] border border-[#232A3B]'
                }`}
              >
                {t.categories[cat]}
              </button>
            );
          })}
        </div>

        {/* Unlocked vault encryption status summary */}
        <div className="flex items-center justify-between text-[11px] text-[#6B768C] font-mono tabular-nums pt-0.5">
          <span>{t.list.encryptionStatus(totalCount)}</span>
          {hasFilters && <span>{t.list.filteredCount(credentials.length)}</span>}
        </div>
      </div>

      {/* Scrollable credentials list */}
      <div className="flex-1 overflow-y-auto">
        {credentials.length === 0 ? (
          <div className="px-6 py-16 text-center space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-[#11151E] border border-[#232A3B] flex items-center justify-center mx-auto text-[#8B95A9]">
              <Search className="w-5 h-5" />
            </div>
            <div className="space-y-1">
              <p className="text-sm font-semibold text-[#F3F5F8]">
                {totalCount === 0 ? t.list.emptyTitle : t.list.noResultsTitle}
              </p>
              <p className="text-xs text-[#8B95A9] max-w-xs mx-auto leading-relaxed">
                {totalCount === 0 ? t.list.emptyDesc : t.list.noResultsDesc}
              </p>
            </div>
            {totalCount === 0 ? (
              <button
                type="button"
                onClick={onAddNew}
                className="inline-flex items-center gap-2 min-h-[44px] px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-sm font-semibold transition-colors whitespace-nowrap"
              >
                <Plus className="w-4 h-4" />
                {t.list.addFirstBtn}
              </button>
            ) : (
              hasFilters && (
                <button
                  type="button"
                  onClick={() => {
                    onSearchChange('');
                    onCategoryChange('all');
                    if (favoritesOnly) onFavoritesToggle();
                  }}
                  className="inline-flex items-center min-h-[44px] px-4 py-2 rounded-xl bg-[#171C28] border border-[#232A3B] text-xs font-medium text-[#F3F5F8] hover:border-[#313B52] whitespace-nowrap"
                >
                  {t.list.resetFiltersBtn}
                </button>
              )
            )}
          </div>
        ) : (
          <ul className="divide-y divide-[#1A202E]">
            {credentials.map((cred) => {
              const meta = CATEGORY_META[cred.category];
              const isSelected = selectedId === cred.id;
              return (
                <li
                  key={cred.id}
                  className={`group flex items-center transition-colors ${
                    isSelected
                      ? 'bg-[#141A26]'
                      : 'bg-transparent hover:bg-[#11151E]/80 active:bg-[#141A26]'
                  }`}
                >
                  <button
                    type="button"
                    aria-current={isSelected ? 'true' : undefined}
                    onClick={() => onSelect(cred.id)}
                    className="flex-1 min-w-0 flex items-center gap-3.5 pl-4 pr-2 py-3.5 min-h-[72px] text-left cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-500"
                  >
                    <div
                      className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${meta.surfaceBg} ${meta.accentText}`}
                    >
                      <CategoryIcon category={cred.category} className="w-[18px] h-[18px]" />
                    </div>

                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="text-sm font-semibold text-[#F3F5F8] truncate">
                          {cred.title}
                        </span>
                        {cred.favorite && (
                          <Star className="w-3.5 h-3.5 text-amber-400 fill-amber-400 shrink-0" />
                        )}
                      </div>
                      <p className="text-xs text-[#A5AFC2] truncate mt-0.5">{cred.username}</p>
                      <div className="flex items-center gap-1.5 text-[11px] text-[#6B768C] mt-1">
                        <span>{t.categories[cred.category]}</span>
                        <span aria-hidden="true">·</span>
                        <span>{formatRelativeTime(cred.updatedAt, t.format, locale)}</span>
                      </div>
                    </div>
                  </button>

                  <div className="flex items-center gap-1 pr-4 shrink-0">
                    <button
                      type="button"
                      onClick={() => onQuickCopyPassword(cred)}
                      title={t.list.quickCopyTitle}
                      aria-label={t.list.quickCopyAria(cred.title)}
                      className="min-w-[44px] min-h-[44px] rounded-xl flex items-center justify-center text-[#8B95A9] hover:text-emerald-400 hover:bg-emerald-500/10 transition-colors"
                    >
                      <Copy className="w-4 h-4" />
                    </button>
                    <ChevronRight
                      className="w-4 h-4 text-[#4A556B] lg:hidden pointer-events-none"
                      aria-hidden="true"
                    />
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
});
