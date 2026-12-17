// Local-server request security (audit P0-2).
// Loopback binding alone does not stop a malicious website in the user's
// browser from POSTing to 127.0.0.1 (CSRF / DNS-rebinding class). Rules:
// - Host header must be loopback (rebinding defence).
// - Origin, when present, must be same-origin loopback; cross-origin
//   state-changing requests are rejected outright.
// - Every state-changing POST needs the random per-process session token
//   (served only inside the same-origin UI page; a cross-origin page
//   cannot read it). Compared in constant time.
// - Value/irreversible operations additionally need {confirm:true}.
import { randomBytes, timingSafeEqual } from 'node:crypto';

export const CONFIRM_REQUIRED = new Set(['/api/transfer', '/api/anchor', '/api/recycle', '/api/drill-kill']);

export function makeSessionToken() {
  return randomBytes(32).toString('hex');
}

function isLoopbackHost(hostHeader) {
  if (!hostHeader) return false;
  const h = String(hostHeader).replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function tokenOk(given, expected) {
  if (!given || !expected) return false;
  const a = Buffer.from(String(given));
  const b = Buffer.from(String(expected));
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Validate a request. Returns {ok:true} or {ok:false, status, error}.
 * `body` is the parsed JSON body for POSTs (may be {}).
 */
export function validateRequest({ method, pathname, headers = {}, body = {}, token }) {
  if (!isLoopbackHost(headers.host)) {
    return { ok: false, status: 403, error: 'forbidden host (loopback only)' };
  }
  if (method !== 'POST') return { ok: true };
  const origin = headers.origin;
  if (origin) {
    let oh = null;
    try { oh = new URL(origin).host; } catch { /* invalid origin */ }
    // Same loopback host but a different port is a different local app.
    if (!oh || !isLoopbackHost(oh) || oh.toLowerCase() !== String(headers.host).toLowerCase()) {
      return { ok: false, status: 403, error: 'cross-origin request rejected' };
    }
  }
  if (!tokenOk(headers['x-veilverify-token'], token)) {
    return { ok: false, status: 403, error: 'missing or invalid local session token' };
  }
  if (CONFIRM_REQUIRED.has(pathname) && body?.confirm !== true) {
    return { ok: false, status: 400, error: 'explicit confirmation required: send {"confirm":true}' };
  }
  return { ok: true };
}

/**
 * Content-Security-Policy for the local dashboard (VV-09/VV-10).
 * The UI is one inline <script> + one inline <style>; both carry a
 * per-process nonce. Injected markup (e.g. from a malicious RPC value
 * that reached innerHTML) cannot execute: inline event handlers and
 * non-nonced scripts are blocked, and the page cannot load or connect
 * to anything except same-origin loopback. style attributes used by
 * the static markup are allowed via style-src-attr only.
 */
export function makeCspNonce() { return randomBytes(16).toString('base64'); }
export function cspHeader(nonce) {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}
