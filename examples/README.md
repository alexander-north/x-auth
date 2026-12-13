# Two-domain sign-in

Deploy the examples only on domains you control. The two apps share the issuer and use independent credentials and browser sessions.

| App | Example origin | Registered callback |
| --- | --- | --- |
| A | `https://app-a.example.com` | `https://app-a.example.com/auth/callback` |
| B | `https://app-b.example.org` | `https://app-b.example.org/auth/callback` |

1. At the issuer's `/admin` page, register each HTTPS origin with private access and the `/auth/callback` path. Save each one-time secret separately. Grant your test identity access to each app.
2. In each example folder copy `wrangler.toml` to `wrangler.local.toml`. Choose a unique Worker name. Replace the custom domain, `APP_ORIGIN`, `OTHER_ORIGIN` and `ISSUER`. Include `/api/auth` in the issuer URL.
3. In each app's folder create an ignored `app.private.json` with `CLIENT_ID`, `CLIENT_SECRET` and `SESSION_SECRET`. Generate a separate base64url-encoded session secret from 32 random bytes per app.
4. After installing the workspace dependencies at the repository root, run `npm run deploy -- --secrets-file app.private.json` inside each app folder.

Sign in to A. Open B and verify that the browser reuses the central identity after any required consent. Sign out of B and check A again. A should remain signed in. The `/me` endpoint displays the local session for testing. Remove debug endpoints from your own application.
