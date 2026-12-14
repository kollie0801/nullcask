import React from 'react';
import { Briefcase, Globe, KeyRound, Landmark, ShoppingBag } from 'lucide-react';
import type { CredentialCategory } from '../types/vault';

export const VaultBrandMark: React.FC<{ className?: string }> = ({ className = 'w-9 h-9' }) => (
  <svg
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    <rect width="64" height="64" rx="16" fill="#11151E" stroke="#232A3B" strokeWidth="2" />
    <path
      d="M32 12L49 18.5V31.5C49 42.2 41.6 50.1 32 53.5C22.4 50.1 15 42.2 15 31.5V18.5L32 12Z"
      fill="#171C28"
      stroke="#10B981"
      strokeWidth="2.5"
      strokeLinejoin="round"
    />
    <circle cx="32" cy="29.5" r="4.4" fill="#10B981" />
    <path d="M30.1 32.5H33.9L35 41.5H29L30.1 32.5Z" fill="#10B981" />
  </svg>
);

export const CategoryIcon: React.FC<{ category: CredentialCategory; className?: string }> = ({
  category,
  className = 'w-4 h-4',
}) => {
  switch (category) {
    case 'finance':
      return <Landmark className={className} />;
    case 'social':
      return <Globe className={className} />;
    case 'work':
      return <Briefcase className={className} />;
    case 'shopping':
      return <ShoppingBag className={className} />;
    default:
      return <KeyRound className={className} />;
  }
};
