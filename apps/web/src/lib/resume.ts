/**
 * Where a person left a page, so coming back to it from the sidebar opens the same place. Keys carry the
 * tenant and user from the sign-in token, so two people on one browser never resume each other's work,
 * and signing out forgets all of it.
 */
import { getToken } from './api';

const PREFIX = 'aisec_resume:';

function who(): string | null {
  const token = getToken();
  const part = token?.split('.')[1];
  if (!part) return null;
  try {
    const payload = JSON.parse(atob(part.replace(/-/g, '+').replace(/_/g, '/'))) as { id?: string; tenantId?: string };
    return payload.id && payload.tenantId ? `${payload.tenantId}:${payload.id}` : null;
  } catch {
    return null;
  }
}

function key(name: string): string | null {
  const id = who();
  return id ? `${PREFIX}${id}:${name}` : null;
}

/** Kept across tabs and restarts: which record to reopen. */
export function remember(name: string, value: string | null): void {
  const k = key(name);
  if (!k || typeof window === 'undefined') return;
  if (value) localStorage.setItem(k, value);
  else localStorage.removeItem(k);
}

export function recall(name: string): string | null {
  const k = key(name);
  return k && typeof window !== 'undefined' ? localStorage.getItem(k) : null;
}

/** Kept for this tab only: how the page looked (filters, scroll). */
export function rememberView<T>(name: string, value: T | null): void {
  const k = key(name);
  if (!k || typeof window === 'undefined') return;
  if (value === null) sessionStorage.removeItem(k);
  else sessionStorage.setItem(k, JSON.stringify(value));
}

export function recallView<T>(name: string): T | null {
  const k = key(name);
  if (!k || typeof window === 'undefined') return null;
  try {
    return JSON.parse(sessionStorage.getItem(k) || 'null') as T | null;
  } catch {
    return null;
  }
}

/** Sign out: nothing of this person's places outlives the sign-in. */
export function forgetAllPlaces(): void {
  if (typeof window === 'undefined') return;
  for (const store of [localStorage, sessionStorage]) {
    for (let i = store.length - 1; i >= 0; i--) {
      const k = store.key(i);
      if (k?.startsWith(PREFIX)) store.removeItem(k);
    }
  }
}
