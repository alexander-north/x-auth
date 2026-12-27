# Integrating an existing application

Use your own issuer URL including the path, for example `https://auth.example.com/api/auth`. The issuer operator controls app registration and admission. Each application controls its local users and permissions.

## App-side contract

1. Use a separate confidential client per app and environment. Register exactly one HTTPS callback. Use `<APP_ORIGIN>/auth/callback` by default or `<APP_ORIGIN>/api/xauth/callback` when keeping a separate login flow. Start with private access. Keep signing keys, client secrets and session secrets server-side.
2. See the [SDK](packages/client/README.md) and [demo](examples/demo.ts). The package is a private TypeScript workspace. Agree on a pinned source revision before adopting it. The app handles GET login, GET callback and same-origin POST logout. Use a same-origin referrer policy on pages containing a logout form.
3. Map the validated issuer and subject together to an existing app user through explicit enrollment. Do not link solely by email. Keep roles, tenants, resource ownership and billing in the app. Require authorization on every protected operation.
4. Keep service-specific authorization, tenant isolation, scheduled jobs and backups independent of the sign-in provider. XAuth discards upstream credentials.
5. Test behind a disabled-by-default switch. Verify denied users receive no app session, an unrelated account cannot access existing records, and existing sessions behave as intended after revocation. The SDK defaults to eight hours. Central logout, withdrawn access and a blocked account do not clear an app cookie. They do end the access token, so userinfo then returns 401. Decide whether sensitive actions need a shorter lifetime or a separate server-side check.
6. Keep one deployment owner per service. Review the pilot and rollback with the operator before changing live login, DNS or account mappings.

## Applications with an existing OIDC client

Use discovery at `<ISSUER>/.well-known/openid-configuration` and require the configured issuer including `/api/auth`. Send `response_type=code`, the exact registered redirect URI, fresh state and nonce, and an S256 PKCE challenge. Keep the verifier and transaction server-side or in an authenticated encrypted host-only cookie. Bind them to the initiating browser, expire them promptly and consume them once. Request only `openid` for identity-only access. Treat `email` as contact information that can change between sign-ins. Add `email` and `profile` only when the app needs them.

After checking the returned state, exchange the code on the server with `client_secret_basic`, the same redirect URI and the verifier. On Workers use `redirect: "manual"` and reject redirects and other unsuccessful responses. Keep codes, secrets, token bodies, callback URLs with queries and session cookies out of logs. Validate the ID token with a maintained OIDC or JOSE library, trusted discovery and JWKS, the expected signing algorithm (currently EdDSA), exact issuer, audience, lifetime, nonce and nonempty subject. Reject missing or inconsistent claims. Keep local sessions independent of Google credentials.

For an account switch, send `prompt=login`. This opens the Google chooser after the issuer sign-in step. The user may choose the same identity. After cancellation or denied access, clearly identify any existing app session that remains active. Never treat the chooser as proof of recent password entry or permission to link accounts.

## Connecting a client to an API

Use a dedicated registration and the [delegated API guide](DELEGATION.md) for an MCP server or other OAuth resource. Website sessions and ID tokens stay on the website. The API validates a separate, audience-bound access token and looks up the same issuer and subject.
