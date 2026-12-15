// Response headers for the built SPA (ADR-046). Single source for `vite preview` (E2E) and checked against
// docker/frontend/nginx.conf by e2e/security.spec.ts. The built index.html has no inline scripts, so
// script-src needs neither a nonce nor 'unsafe-inline'. style-src keeps 'unsafe-inline' because React
// style={{…}} attributes cannot carry a nonce; inline styles cannot execute code (unchanged from K1).
export const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

export const SECURITY_HEADERS = {
  "Content-Security-Policy": CSP,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};
