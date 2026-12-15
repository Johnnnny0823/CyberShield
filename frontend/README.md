# CyberShield frontend

React 19 single-page app built with Vite and routed with react-router (ADR-046; it replaced Next.js).
All data comes from the FastAPI backend over same-origin `/api/*` calls with the HttpOnly session cookie and a
double-submit CSRF token (`src/lib/api.ts`). No secrets or server-side logic live in the browser bundle.

| Command                              | What it does                                                                                                                                                |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run dev`                        | Vite dev server on 127.0.0.1:3000, proxies `/api` to `CS_API_URL` (default `http://127.0.0.1:8000`). No CSP in dev (Fast Refresh needs an inline preamble). |
| `npm run build`                      | Production build to `dist/` (no inline scripts).                                                                                                            |
| `npm run preview`                    | Serves `dist/` with the production security headers (`security-headers.mjs`) and the `/api` proxy; used by E2E.                                             |
| `npm run typecheck` / `npm run lint` | `tsc --noEmit` / ESLint.                                                                                                                                    |
| `npm run test:e2e`                   | Playwright against an isolated API + `vite preview`.                                                                                                        |

Pages live in `src/app/**/page.tsx` (same URLs as before); the route table is in `src/main.tsx`.
`src/lib/router.tsx` adapts react-router to the `Link href` / `useRouter` / `usePathname` call style.

Container: `Dockerfile` builds `dist/` and serves it with unprivileged nginx (`nginx.conf`): SPA fallback,
`/api` proxy, gzip for static files only, and headers generated from `security-headers.mjs`.
