# Ender HTTP Security Bridge

`AuthenticationMiddleware` resolves Bearer tokens or session identities to request-scoped `Principal` values. Any invalid Authorization header fails closed rather than falling back to a browser session. `AuthorizationMiddleware` uses an application-provided **server-side** permission policy. `CsrfMiddleware` checks one-time session tokens for unsafe browser methods (`X-CSRF-Token`). Configure separately for session-backed pages and stateless API routes.

Browser order: `SessionMiddleware` -> `AuthenticationMiddleware` (optional for login pages) -> `AuthorizationMiddleware` -> `CsrfMiddleware` -> handlers. Build `CsrfTokenManager::Generate($Session, 'POST:/form')` in the form GET handler. HTTP security responses expose translated messages through the common translation contract. These primitives are not a fully audited production security suite.
