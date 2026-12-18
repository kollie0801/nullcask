import { useEffect, useRef, type RefObject } from 'react';

const modalStack: symbol[] = [];
let addedBodyOverflowClass = false;

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) => {
    if (el.hasAttribute('hidden') || el.getAttribute('aria-hidden') === 'true') {
      return false;
    }
    const style = window.getComputedStyle(el);
    return style.display !== 'none' && style.visibility !== 'hidden';
  });
}

/**
 * Shared modal/sheet hook that handles topmost Escape-key dismissal, focus
 * save/restore, initial focus placement, Tab focus trapping inside containerRef,
 * and stack-managed background body scroll locking.
 */
export function useModalBehavior(
  open: boolean,
  onClose: () => void,
  containerRef?: RefObject<HTMLElement | null>
): void {
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!open) return;

    const modalId = Symbol('modal');
    const previouslyFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    if (modalStack.length === 0 && !document.body.classList.contains('overflow-hidden')) {
      document.body.classList.add('overflow-hidden');
      addedBodyOverflowClass = true;
    }
    modalStack.push(modalId);

    const container = containerRef?.current;
    if (container && (!document.activeElement || !container.contains(document.activeElement))) {
      const focusables = getFocusableElements(container);
      if (focusables.length > 0) {
        focusables[0].focus();
      } else if (container.tabIndex >= 0 || container.hasAttribute('tabindex')) {
        container.focus();
      }
    }

    const handleKeyDown = (e: KeyboardEvent) => {
      if (modalStack[modalStack.length - 1] !== modalId) return;

      if (e.key === 'Escape') {
        onCloseRef.current();
        return;
      }

      if (e.key !== 'Tab' || !containerRef?.current) return;

      const currentContainer = containerRef.current;
      const focusables = getFocusableElements(currentContainer);
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;

      if (e.shiftKey) {
        if (!active || !currentContainer.contains(active) || active === first) {
          e.preventDefault();
          last.focus();
        }
      } else if (!active || !currentContainer.contains(active) || active === last) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);

    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      const idx = modalStack.lastIndexOf(modalId);
      if (idx !== -1) {
        modalStack.splice(idx, 1);
      }
      if (modalStack.length === 0 && addedBodyOverflowClass) {
        document.body.classList.remove('overflow-hidden');
        addedBodyOverflowClass = false;
      }
      if (previouslyFocused && previouslyFocused.isConnected) {
        previouslyFocused.focus();
      }
    };
  }, [open, containerRef]);
}
