import React from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';

interface ErrorBoundaryState {
  hasError: boolean;
}

function getFallbackCopy(): { message: string; reload: string } {
  let lang: string | null = null;
  try {
    const saved = window.localStorage.getItem('nullcask_locale');
    if (saved === 'zh-TW' || saved === 'en' || saved === 'ja') {
      lang = saved;
    }
  } catch {
    // Fall back to navigator.language
  }

  if (!lang) {
    lang = typeof navigator !== 'undefined' && navigator.language ? navigator.language : 'zh-TW';
  }

  const lower = lang.toLowerCase();
  if (lower.startsWith('ja')) {
    return {
      message:
        '予期しない表示エラーが発生したため、安全のため画面を中断しました。端末内の暗号化データは保護されています。再読み込みしてロックを解除してください。',
      reload: 'NullCask を再読み込み',
    };
  }
  if (lower.startsWith('zh')) {
    return {
      message:
        '發生非預期的介面錯誤，為確保安全已中斷目前畫面。您的本機加密資料未受影響，請重新載入並解鎖金庫。',
      reload: '重新載入 NullCask',
    };
  }
  return {
    message:
      'An unexpected interface error occurred and the view was halted for safety. Your local encrypted vault is intact — reload to unlock.',
    reload: 'Reload NullCask',
  };
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(): void {
    // Intentionally avoid logging sensitive state to console
  }

  private handleReload = () => {
    window.location.reload();
  };

  render(): React.ReactNode {
    if (this.state.hasError) {
      const copy = getFallbackCopy();
      return (
        <div className="min-h-dvh bg-[#090B10] text-[#F3F5F8] flex items-center justify-center p-6">
          <div className="w-full max-w-md rounded-2xl bg-[#11151E] border border-[#232A3B] p-6 text-center space-y-5">
            <div className="w-12 h-12 rounded-2xl bg-red-500/12 border border-red-500/30 text-red-400 flex items-center justify-center mx-auto">
              <ShieldAlert className="w-6 h-6" />
            </div>
            <div className="space-y-1.5">
              <h1 className="text-base font-semibold text-[#F3F5F8]">NullCask</h1>
              <p className="text-xs text-[#8B95A9] leading-relaxed">{copy.message}</p>
            </div>
            <button
              type="button"
              onClick={this.handleReload}
              className="w-full h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#04140D] text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors"
            >
              <RefreshCw className="w-4 h-4" />
              <span>{copy.reload}</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
