# XAuth TypeScript client

`@x-auth/client` is a Fetch API relying-party client for Workers and other runtimes with Web Crypto. The workspace package is bundled with each app. Use this source tree or vendor the reviewed client source and its pinned dependencies. The package isn't published to npm.

Register a confidential OIDC client with the exact redirect URI `<APP_ORIGIN>/auth/callback` and scopes `openid profile email`. Where an existing login owns that path, register `<APP_ORIGIN>/api/xauth/callback` and pass `{ basePath: "/api/xauth" }`. Use the returned client's `paths.login`, `paths.callback` and `paths.logout` to route requests. The exported `authPaths` retains the defaults.

The default token endpoint authentication method is `client_secret_basic`. Pass `{ tokenAuthMethod: "client_secret_post" }` to `createAuthClient` if the client registration uses that method.

| Binding | Value |
| --- | --- |
| `ISSUER` | `https://auth.example.com/api/auth` |
| `APP_ORIGIN` | The app's HTTPS origin |
| `CLIENT_ID` | The app's issued client ID |
| `CLIENT_SECRET` | The app's issued client secret |
| `SESSION_SECRET` | The app's independently generated 32-byte base64url key |

Generate each session key with `node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))"` and store it in the app's secret bindings.

```ts
import { authPaths, createAuthClient, type AuthEnvironment } from "@x-auth/client";

export default {
  async fetch(request: Request, env: AuthEnvironment): Promise<Response> {
    const auth = createAuthClient(env);
    const handled = await auth.handle(request);
    if (handled) return handled;

    const session = await auth.getSession(request);
    if (!session) return Response.redirect(new URL(authPaths.login, env.APP_ORIGIN));

    return Response.json(
      { issuer: session.issuer, subject: session.sub },
      { headers: { "Cache-Control": "no-store" } },
    );
  },
};
```

| Route | Behavior |
| --- | --- |
| `GET /auth/login` | Starts authorization code flow with S256 PKCE, state, and nonce. An optional `returnTo` query parameter accepts an app-relative path. |
| `GET /auth/callback` | Exchanges the code and validates the signed ID token before opening the app session. |
| `POST /auth/logout` | Clears the app's cookies and redirects home. Submit a form from the same origin as the app. The issuer session continues. |

`getSession(request)` returns the app's verified local identity or `undefined`. Use `(issuer, sub)` to identify a user. Name and email are optional signed ID-token claims. The encrypted, authenticated, host-only session cookie stores the selected claims and expiration. Access, refresh and ID tokens stay out of the browser session.

The client checks the configured issuer and website subject before calling `authorizeSession` and on every session read. XAuth reserves the case-sensitive `reviewer_` prefix for managed demo accounts that grant delegated API access only. The client rejects the entire prefix, even in previously issued cookies. `isWebsiteSubject(sub)` checks only the subject format and reserved prefix. It cannot authenticate a request or authorize access to app data.

### Account choice and consent

Normal login reuses the issuer session. Append `?prompt=login` to the login path to request Google account selection or `?prompt=consent` to review app permissions again. Selecting an account updates the central browser session. Other apps keep their local sessions. Account selection alone does not prove recent password entry or permission to link identities. An app must separately verify and authorize any link. Duplicate and unsupported prompts return HTTP 400.

### Optional local authorization

```ts
const auth = createAuthClient(env, {
  authorizeSession: async ({ issuer, sub }) => {
    const account = await lookupLocalAccount(issuer, sub);
    return account?.enabled === true;
  },
});
```

Supply your own lookup for the verified issuer and subject. The callback receives a frozen `Readonly<Session>` after ID token validation and before cookie creation. Only a resolved boolean `true` permits issuance. Any other result or exception returns HTTP 403, clears the transaction cookie and leaves any existing app session unchanged. Omitting the hook preserves the default login flow.

The hook runs only at sign-in. Check current membership and permissions on protected requests, including after account linking or revocation.

### Session lifetime

The default local session lasts eight hours and can be configured with `sessionMaxAge` in seconds. Each login transaction lasts ten minutes. The transaction cookie belongs to the most recent sign-in attempt in that browser on that host. The app uses stateless sessions. A copied session cookie remains usable until it expires or the app rotates its session key.

Run `npm test --workspace @x-auth/client` from the repository root with Node 24 after installing the workspace dependencies.
