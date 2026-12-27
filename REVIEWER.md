# Sample reviewers for delegated APIs

A reviewer signs in with a dedicated login and password and approves the exact permissions shown. Each account belongs to one OAuth client, API, website and callback. You can provision several reviewers for the same client or for independent clients. Each gets a stable subject and separate private data. The option is disabled by default and unavailable in demo mode.

## Before enabling reviewers

1. Apply the [delegation and reviewer migrations](OPERATIONS.md#delegated-access-migration) through `0008_reviewers.sql`. Keep existing website and private test registrations intact. Use [delegated registration](DELEGATION.md) to create a directory client with one exact HTTPS callback and the token method confirmed by the host. Require S256 PKCE. The website must allow public admission or have an explicit grant for the subject. Reviewer login cannot claim an invitation or file an access request.
2. Keep the `INTERACTIVE` rate limiter. The reviewer form and management actions require it. Budget for password verification in the Worker and monitor throttling.
3. Verify that the API enforces the contract below. Check regular users on both clients before offering sample access.
4. For a new installation set the private Worker binding `REVIEWER_ACCESS` to the literal string `managed`. Leave it unset to disable all sample access. Existing installations should follow the upgrade steps below.

## Operator controls

Sign in as the verified operator within the last 15 minutes. Go to **Admin → Sample reviewers**. Use a unique password manager entry per reviewer. The dashboard accepts 24–128 printable ASCII characters without spaces. Generate at least 128 bits of randomness. Passwords are never returned by the dashboard. The private database stores a salted Better Auth verifier.

- **Add a reviewer**. Check the client ID, resource and callback. Enter a unique login (3–80 ASCII letters, digits, periods, underscores or hyphens), password and the minimum permitted API scopes. Enable renewal only if needed. The client must support refresh and the reviewer must explicitly approve `offline_access`. The user record is created on first successful authentication.
- **Rotate password and end access**. Replace the password and revoke that reviewer's grants, pending codes and sessions. Their subject and private drafts remain the same. Another reviewer can remain connected.
- **Disable reviewer and revoke access**. Remove the verifier and end the reviewer's access. The login and subject remain reserved. Set a new password to enable the account again. An operator block on the subject takes precedence over these controls.

The client and destination cannot be edited in place. Create a distinct account for a different destination. Treat review accounts and verifiers as private configuration. They are excluded from the scheduled recovery inventory. Keep access details in a password manager and plan for reprovisioning after database loss.

## Upgrade an existing single reviewer

1. Keep the original `REVIEWER_ACCESS` JSON secret byte-for-byte unchanged across the database migration and issuer deployment. No password, subject, callback or connection change is necessary. The original account works alongside additional accounts.
2. To move its controls to the dashboard, choose **Import the configured reviewer and keep its connection**. Import copies the original identity, verifier and permissions, and recognizes only its verified existing grant. It preserves pending codes, the current access and refresh tokens and their original deadlines. Retry after reloading if a simultaneous approval changed the grant. A stale or unverifiable grant must be revoked first.
3. Once imported, the database record takes precedence even if disabled. Confirm that the original connection still works before replacing the old JSON binding with `managed`. Never put the original secret in source control or restore it on an old Worker after changing the reviewer password. Disable affected accounts and remove the original binding before any downgrade to a release without dashboard support.

## API and sign-in contract

Start from the host's **Connect** action. Only a matching, signed, unexpired authorization request offers **Use the sample reviewer account**. The form lists no reviewer logins. A server-only Better Auth plugin uses the adapter to issue a 15-minute session and resumes OAuth consent through the provider's hook pipeline. The browser receives no session cookie. The sample subject cannot use general sign-in, account management or website access.

Keep public search, preview and copying on the normal catalog. On every protected call verify the JWT, issuer, audience, client, scopes, expiry and uncached status of this exact bearer token. Require `active === true`. Require `account_type === "reviewer"` for a verified `sub` matching `^reviewer_[0-9a-f]{32}$` and the pinned directory client. Require `account_type === "user"` for ordinary subjects outside the reserved `reviewer_` namespace. Reject missing, unknown or conflicting markers.

Use the normal verified issuer and subject owner key for every private read and write, including lookups by ID. Seed only fictional drafts. Enforce normal quotas and keep writes private. Anyone sharing a login shares its drafts. A new approval replaces the previous connection for that subject and client. Other accounts retain their connections.

Use only the directory's private review fields for credentials. Keep sample data available for re-review. Update the private review details after rotation. Before submitting, test public content, cross-account denials, consent, refresh and revocation through the real host. Use `npm test` and the bundled Worker smoke test with disposable identities for local verification.
