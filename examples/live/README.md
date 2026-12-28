# Live sign-in demo

This optional example hosts an isolated issuer and two applications. The [project website](https://xauth.xandernorth.com/#demo) also offers a simulation that requires no Google account.

Visitors authenticate with Google or a passkey in this isolated deployment. Managed demo accounts for delegated APIs cannot sign into either website. Leave `DELEGATED_APIS` and `REVIEWER_ACCESS` unset.

## Deployment boundary

Use an empty D1 database, three new HTTPS hostnames, an independent Google OAuth project and web client, unique rate-limit namespaces and fresh issuer, client and session secrets. Never attach these Workers to a production database or reuse credentials. The demo does not need archive access, Google API access beyond identity, or a public admin setup endpoint.

- **Issuer** — Use a local Wrangler configuration beside `issuer.ts`. Follow the root issuer configuration, set `main` to `issuer.ts`, use `../../dist` for assets and `../../migrations` for D1 migrations. Set `ORIGIN` to the exact HTTPS issuer origin, `DEMO_WORKSPACE` to the Workspace origin, `SUPPORT_EMAIL` to the operator email and `DEMO_MODE` to `setup`. To verify a URL-prefix property, set the optional public `GOOGLE_SITE_VERIFICATION` value for the demo homepage.
- **Maintenance** — Bind a SQLite Durable Object named `CLOCK` to the exported `DemoClock` class with a new SQLite class migration. It schedules its next alarm before cleanup. No cron or archive binding is needed. Apply the core migrations and then `schema.sql` to the fresh demo database before sign-in. Insert one row into `demo_origin(origin)` with the exact issuer origin. The demo schema is deliberately separate from core migrations.
- **Apps** — Deploy `app.ts` twice. Set `APP` to `workspace` or `analytics`, `APP_ORIGIN` to that app’s origin, `OTHER_ORIGIN` to the other one, and `ISSUER` to the issuer origin plus `/api/auth`. Each uses its own `REQUESTS` rate-limit binding, confidential client ID and secret, and random 32-byte session key. Bind `SESSIONS` to the issuer’s named `DemoSessions` service entrypoint. Neither app receives D1 access.

## Launch and shutdown

1. Build the browser bundle from the repository root. Deploy the issuer using its dedicated config and the [issuer instructions](../../README.md#host-an-issuer). Verify the Google identity and set `ADMIN_USER_ID` before registering apps.
2. Visit `/health` to initialize the clock. Register only Workspace and Analytics, each with public admission and its exact `/auth/callback`. Deploy both apps and test consent, SSO, app logout and account reset as the operator.
3. Confirm successful cleanup in `/admin`. Set `DEMO_MODE` to `public` and redeploy the demo issuer. The public dashboard is read-only for the verified operator. Google enrollment stops when cleanup fails or becomes stale. Keep the Google audience, consent screen and privacy notice consistent with the deployed policy.
4. To stop access, deploy the issuer with `DEMO_MODE` set to `paused`. The service binding will reject app sessions. Cleanup continues. Keep the same operator and clock bindings.

## Data lifetime

Issuer and local sessions last up to 30 minutes. Ending all demo sessions clears saved consents and invalidates existing app sessions on their next check. The apps also reject sessions while an account is blocked or after it is deleted. A credential saved in a visitor’s password manager must be removed there separately.

Cleanup runs every 15 minutes in bounded batches. It removes expired records, audit events older than seven days and ordinary visitor accounts after seven days without sign-in, app token issuance or passkey enrollment. It protects the operator and application owners. There is no monthly archive. Cloudflare D1 recovery history may persist for up to 30 days. The demo permits up to 1,000 accounts and five passkeys per account.
