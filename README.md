# XAuth

[Project site](https://xauth.xandernorth.com/) · [Documentation](https://xauth.xandernorth.com/docs/) · [Architecture](https://xauth.xandernorth.com/architecture/) · [Simulation](https://xauth.xandernorth.com/#demo) · [Live demo](https://xauth-demo.xandernorth.com/)

Self-hosted single sign-on for applications on different domains. XAuth runs an OpenID Connect issuer on Cloudflare Workers and D1. People sign in with Google and can add a passkey for subsequent visits. Each application keeps its own session cookie and decides what its users can do.

**Release candidate.** Intended for applications you operate. Review the [security boundaries](SECURITY.md) before admitting other users. This repository contains the issuer, a TypeScript client, two example applications and a scheduled maintenance Worker.

## How sign-in works

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Application
    participant X as XAuth
    participant G as Google
    B->>A: Sign in
    A-->>B: Redirect with state, nonce and PKCE challenge
    B->>X: Authorize
    alt Active issuer session
        X->>X: Reuse session
    else Enrolled passkey
        X->>B: WebAuthn challenge
        B-->>X: Signed assertion
    else Google sign-in
        X->>G: Request identity
        G-->>X: Verified identity
    end
    X-->>B: Review access when needed
    B->>A: Return with authorization code and state
    A->>X: Exchange code with verifier and client credentials
    X-->>A: Signed ID token after admission check
    A-->>B: Set a host-only session cookie after validation
```

A second app can reuse the central session through a redirect. No shared parent domain is required. XAuth uses [Better Auth](https://www.better-auth.com/) for the provider, Google sign-in and passkeys. The [client](packages/client/README.md) uses [oauth4webapi](https://github.com/panva/oauth4webapi). Applications can also use their own OIDC library.

## Test it locally

You need Node.js 24 and npm. These commands install the dependencies, run the tests and check a production build. They use made-up identities and temporary local databases. The last one starts the built issuer on your computer and checks that it prepares a Google redirect, without contacting Google.

```sh
npm ci --ignore-scripts
npm run check
npm test
npm run build
npx wrangler deploy --dry-run --outdir .wrangler/smoke
node scripts/smoke.mjs
```

None of this needs credentials. To sign in from a browser, you need your own HTTPS deployment and Google client.

## Host an issuer

1. Choose a stable HTTPS hostname. The host determines the passkey relying party and the issuer URL is part of every application's account key. Use separate domains and credentials for testing and production.
2. Create a Google OAuth web client. Set its redirect URI to `https://auth.example.com/api/auth/callback/google` with your host substituted. Use only `openid`, `email` and `profile`. Check the sign-in audience, support contact, privacy page and terms for your deployment.
3. Authenticate Wrangler and provision a D1 database in your Cloudflare account.

```sh
npx wrangler login
npx wrangler d1 create xauth-example
```

4. Copy `wrangler.jsonc` to `wrangler.local.jsonc` next to it. Set a unique Worker name, custom-domain route, `ORIGIN` without a trailing slash, `SUPPORT_EMAIL` and the D1 name and ID. The example rate-limit namespace IDs should be unique to your deployment. Keep the `DB` binding name.
5. Create an ignored `issuer.private.json` with three string properties. Use `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` from the web client and a stable `BETTER_AUTH_SECRET` generated from at least 32 random bytes. Store these securely. Never use example values or commit this file.
6. For a new installation, apply the migrations and deploy. Substitute your database name if you changed it. Existing installations must follow the [staged demo grant upgrade](https://github.com/alexander-north/x-auth/blob/main/OPERATIONS.md#managed-demo-accounts) before applying migration 0011.

```sh
npx wrangler d1 migrations apply xauth-example --remote --config wrangler.local.jsonc
npm run deploy -- --secrets-file issuer.private.json
```

7. Visit `/health`, then `/login` and sign in as the intended operator. In a private D1 console, verify the exact email, verified status and Google binding before selecting the internal ID. Do not publish this output.

```sql
SELECT u.id, u.email, u.emailVerified
FROM user AS u JOIN account AS a ON a.userId = u.id
WHERE a.providerId = 'google' AND u.emailVerified = 1
  AND u.email = 'operator@example.com';
```

8. After confirming a single match, set `ADMIN_USER_ID` using `npx wrangler secret put ADMIN_USER_ID --config wrangler.local.jsonc`. Open `/admin` to register your first application. The dashboard is unavailable until the verified operator is configured.
9. Set up [maintenance and recovery](OPERATIONS.md) before relying on scheduled cleanup or backups. Test sign-in with the [two example apps](examples/README.md) or [integrate an existing application](INTEGRATION.md).

## Using a shared source tree

Keep each deployment's local configuration and credentials outside version control. Deploy a reviewed commit from a clean checkout. The template names and database IDs are examples. A production issuer uses `src/index.ts` and its own non-demo bindings. Leave `DEMO_MODE` unset.

- Set `APP_NAME` for the issuer name displayed in the UI and passkey prompts. Optionally set `APP_SHORT_NAME` for shorter references. Use up to 64 letters, digits, spaces, dots, underscores or hyphens, starting with a letter or digit. The default is XAuth.
- When migrating an existing UI with a custom request header, set `UI_HEADER` to its existing `X-` prefixed name. The browser and issuer use it together for account and passkey requests. The default is `X-XAuth`.
- Preserve the issuer hostname, origin, signing keys, app credentials and callback URLs. Set `OTHER_ORIGIN` in both example apps if you use the cross-app links.
- Before deploying, compare Cloudflare bindings with the last working version. Keep a private record of the source commit, configuration, recovery key location and rollback version. Rehearse recovery with the existing archive.

## Access and sessions

| Mode | Who can sign in |
| --- | --- |
| Private | Accounts you have granted access |
| Invite | Granted accounts, plus email addresses you invite. An invitation belongs to the first verified account that claims it |
| Request | Granted accounts. Anyone else is added to a list for you to review |
| Public | Anyone who signs in |

XAuth doesn't email invitations, so let people know yourself. App roles, tenant isolation, billing and account linking belong in the app. Identify an account by its exact issuer and subject together. A person may have several independent Google identities.

Each Google sign-in refreshes the stored email and verification status. The subject never changes. If Google confirms that an address now belongs to a different Google account, the previous holder loses that address, their issuer sessions and any unclaimed invitation to it. They keep their subject, grants and claimed invitations, and must sign in with Google again.

Issuer sessions last seven days and activity does not extend them. A passkey works only if the account has signed in with Google within the last 30 days. Dashboard changes require a sign-in within the last 15 minutes. The operator can end an account's sessions, remove its passkeys or block it. Blocking ends issuer sessions and access tokens and refuses new sign-ins until it is reversed.

The issuer checks admission again at token exchange. Withdrawing access also deletes access tokens already issued for that app. Existing local sessions can survive withdrawal, blocking, account deletion and central logout. The SDK default is eight hours. To end local access immediately, check membership on protected requests or use revocable app sessions.

## Delegated API access

An operator can opt in to [OAuth access for registered APIs and MCP servers](DELEGATION.md). People review the client, API and requested permissions before granting access. Access tokens last five minutes. With explicit offline consent, the client can renew them automatically until 30 days of inactivity or 90 days from approval. They can end it from their account without signing out of the website. APIs that need immediate revocation must check current status on every request.

[Managed demo accounts](REVIEWER.md) let an operator provide isolated sample access to one registered API client. The feature is opt-in. Demo credentials cannot sign in to websites.

## Contributing

Start with [the contribution guide](CONTRIBUTING.md). Use synthetic examples and review the [security policy](SECURITY.md) before reporting a concern.

Licensed under [Apache 2.0](LICENSE). Dependencies retain their own licenses.
