'use client';

import { useEffect, useRef } from 'react';

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * A drawer that behaves as a modal dialog (8 October 2026): focus moves into it when it opens, Tab and
 * Shift+Tab stay inside it, Escape closes it, and focus goes back to whatever opened it.
 */
export function useDialog<T extends HTMLElement>(onClose: () => void) {
  const ref = useRef<T | null>(null);
  const close = useRef(onClose);
  close.current = onClose;

  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const node = ref.current;
    const first = node?.querySelector<HTMLElement>(FOCUSABLE);
    (first ?? node)?.focus();

    const onKey = (e: KeyboardEvent) => {
      if (!node) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        close.current();
        return;
      }
      if (e.key !== 'Tab') return;
      const items = [...node.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.offsetParent !== null || el === document.activeElement);
      if (!items.length) {
        e.preventDefault();
        return;
      }
      const at = items.indexOf(document.activeElement as HTMLElement);
      if (e.shiftKey && (at <= 0 || !node.contains(document.activeElement))) {
        e.preventDefault();
        items[items.length - 1].focus();
      } else if (!e.shiftKey && (at === items.length - 1 || !node.contains(document.activeElement))) {
        e.preventDefault();
        items[0].focus();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      if (opener && document.contains(opener)) opener.focus();
    };
  }, []);

  return ref;
}

/** Arrow keys, Home and End move between the tabs of a tablist, as the ARIA tab pattern has it. */
export function onTabKeys<Id extends string>(e: React.KeyboardEvent<HTMLElement>, ids: readonly Id[], current: Id, select: (id: Id) => void, idPrefix: string): void {
  const at = ids.indexOf(current);
  let next = -1;
  if (e.key === 'ArrowRight') next = (at + 1) % ids.length;
  else if (e.key === 'ArrowLeft') next = (at - 1 + ids.length) % ids.length;
  else if (e.key === 'Home') next = 0;
  else if (e.key === 'End') next = ids.length - 1;
  if (next < 0) return;
  e.preventDefault();
  select(ids[next]);
  document.getElementById(`${idPrefix}-tab-${ids[next]}`)?.focus();
}
