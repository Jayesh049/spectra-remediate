export const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:4000';

export function getToken(): string | null {
  if (typeof window === 'undefined') return null;
  return localStorage.getItem('aisec_token');
}

export function setToken(token: string | null) {
  if (typeof window === 'undefined') return;
  if (token) localStorage.setItem('aisec_token', token);
  else localStorage.removeItem('aisec_token');
}

/**
 * The API's own words for a failure. Our routes answer `{ error: "..." }`; Fastify's built-in
 * errors answer `{ statusCode, error: "Payload Too Large", message: "..." }`, where `error` is only the
 * HTTP reason phrase and `message` says what happened.
 */
function failureMessage(body: unknown, fallback: string): string {
  if (body && typeof body === 'object') {
    const { error, message, statusCode } = body as { error?: unknown; message?: unknown; statusCode?: unknown };
    if (typeof statusCode === 'number' && typeof message === 'string' && message) return message.charAt(0).toUpperCase() + message.slice(1);
    if (typeof error === 'string' && error) return error;
    if (typeof message === 'string' && message) return message;
  }
  return fallback;
}

function clearStaleSessionAndSendToLogin() {
  if (typeof window === 'undefined') return;
  // Stale JWT in localStorage leaves pages on "Unauthorized" instead of login.
  setToken(null);
  const path = window.location.pathname || '';
  if (path === '/login' || path === '/signup') return;
  const next = `${path}${window.location.search || ''}`;
  window.location.assign(`/login?next=${encodeURIComponent(next || '/')}`);
}

export async function api<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetch(`${API_URL}${path}`, { ...init, headers });
  if (!res.ok) {
    if (res.status === 401 && token) {
      clearStaleSessionAndSendToLogin();
    }
    const err = await res.json().catch(() => null);
    throw new Error(failureMessage(err, res.statusText || `HTTP ${res.status}`));
  }
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) return res.json();
  return res as unknown as T;
}

/**
 * A multipart upload that says how far it has got. fetch cannot report how much of a request body
 * has been sent, and an upload can be gigabytes, so this one uses XMLHttpRequest.
 */
export function apiUpload<T = any>(path: string, form: FormData, onProgress?: (sent: number, total: number) => void): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${API_URL}${path}`);
    const token = getToken();
    if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`);
    if (onProgress) {
      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable) onProgress(event.loaded, event.total);
      };
    }
    xhr.onload = () => {
      let body: unknown = null;
      try {
        body = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        // not JSON: the status text is all there is
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body as T);
      else reject(new Error(failureMessage(body, xhr.statusText || `HTTP ${xhr.status}`)));
    };
    // The browser reports only that the connection ended. The usual causes, most likely first: a
    // file in OneDrive (or another synced folder) that is online-only and could not be downloaded
    // in time for the browser to read it, then the API stopping or restarting.
    xhr.onerror = () =>
      reject(
        new Error(
          'The upload stopped before it finished. If the file or folder is in OneDrive (or another synced folder) and is online-only, ' +
            'Windows could not download it fast enough for the browser: right-click it, choose "Always keep on this device", wait for it to ' +
            'download, then try again. Otherwise check that the API is running.'
        )
      );
    xhr.onabort = () => reject(new Error('The upload was cancelled.'));
    xhr.send(form);
  });
}
