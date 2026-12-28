# Managed demo accounts

A demo account lets someone try one delegated API with sample data. It can serve a directory review, a guided demonstration or QA. The description is for the operator. It never grants permissions.

A demo login cannot start a website session, link a provider, enroll a passkey or open account management. Personal accounts continue to use Google and passkeys. XAuth's separate public example deployment (`DEMO_MODE`) disables delegation altogether.

## Enable the feature

1. Apply the [database migrations](OPERATIONS.md#delegated-access-migration) through `0010_demo_proof.sql` before updating the issuer. Register a [dedicated OAuth client](DELEGATION.md) with one exact HTTPS callback, S256 PKCE and the minimum scopes. Preserve the website registration.
2. Check the receiving API against the contract below with disposable accounts. Test a personal account as well. Leave the feature off for any API that cannot isolate demo data.
3. Keep the `INTERACTIVE` rate limiter. Login and management require it. Budget for password verification in the Worker and monitor throttling.
4. Set the private Worker binding `REVIEWER_ACCESS` to the literal string `managed`. Leave it unset to disable all demo access. Disable individual accounts before removing the binding if access must stay revoked when the feature returns. Any value other than `managed` disables demo access, including an old JSON configuration.

## Manage accounts

Sign in as the verified operator within the last 15 minutes. Open **Admin → Demo accounts**.

- **Create demo account**. Check the client, API, callback and scopes. Enter an optional description and a unique, case-sensitive username of 3–80 ASCII letters, digits, periods, underscores or hyphens. Generate a unique password with at least 128 bits of randomness in a password manager. Save it before submitting. The dashboard accepts 24–128 printable ASCII characters without spaces. It never returns the password or the salted Better Auth verifier.
- **Choose a deadline**. Access stops at 00:00 UTC at the start of the selected date. Leave the date blank for ongoing access, including recurring reviews. Change the deadline when rotating the password. The issuer checks expiry at sign-in, exchange, renewal and online status. Offline JWT checks alone cannot enforce this cutoff.
- **Approve API access**. Public applications need no extra step. Private, invite and request applications require a separate grant for the exact subject and linked website. A demo login cannot claim an invitation or file an access request. Withdrawing the grant ends the connection. A public application still admits the subject under its public policy.
- **Disconnect and keep password**. End this account's sessions, pending codes and connection. Someone with the password can sign in again. Use rotation or disabling if the credential was disclosed.
- **Rotate password and end access**. Replace the password and end this account's grants, pending codes and sessions. The subject, its data and other accounts' connections stay intact.
- **Disable and revoke access**. Clear the verifier and end access. The username and subject remain reserved. Re-enabling requires a new password. Separate operator blocks and admission rules still apply.

Use a separate account for each audience. Copy the subject from the dashboard to provision sample data. The destination is fixed at creation. Anyone sharing a login shares its data, and a new approval replaces the previous connection for that login. Keep directory credentials in private review fields, update them after rotation and retain working sample data for re-review.

## Upgrade an existing single reviewer

**Before deploying this version**, check the current binding. If it already reads `managed`, no conversion is needed. If it contains a JSON policy, use the [last release with dashboard import](https://github.com/alexander-north/x-auth/tree/e833bfa381d1104f63fbf5f883e86609d3d7b740) first. Follow its [upgrade instructions](https://github.com/alexander-north/x-auth/blob/e833bfa381d1104f63fbf5f883e86609d3d7b740/REVIEWER.md#upgrade-an-existing-single-reviewer) through import, connection verification and switching the binding to `managed`. Do not start a fresh authorization to test an existing connection.

The exact grant saved during import remains usable under the account's current policy and original maximum lifetime. Migration 0010 adds a proof bound to the full grant ID, subject and account generation. New approvals get a proof immediately. For existing grants the issuer saves it on the next successful exchange or renewal. Status reads never perform an upgrade. Verify a second renewal with the same grant before retiring the previous format. Disconnect, rotate or disable the account to revoke the imported connection. Never restore the old secret.

## API and sign-in contract

Start with **Connect** in the host. Only a matching signed authorization request offers **Use a demo account**. The form lists no usernames. A server-only Better Auth plugin uses the adapter to issue a 15-minute session and resumes consent through the provider's hooks. The browser receives no demo session cookie. Renewal requires client support and explicit approval of `offline_access`.

For compatibility, the route remains `/review`, the binding remains `REVIEWER_ACCESS`, and demo subjects and status values retain the original reviewer names. Never rewrite a subject to change its display label.

For each protected request verify the JWT, issuer, audience, client, scopes, lifetime and uncached [online status](DELEGATION.md#validate-every-api-request) of the exact bearer token. Require `active === true` and the following agreement.

| Verified subject | Required account type | Permitted client |
| --- | --- | --- |
| Matches `^reviewer_[0-9a-f]{32}$` | `reviewer` | Explicitly approved demo client for this API |
| Valid personal subject outside the entire `reviewer_` namespace | `user` | Registered personal client for this API |

Reject missing, malformed or conflicting values. Website clients must reject the entire reserved prefix before mapping an identity and on every local session read. Never infer access from an email address, submitted username or client ID alone.

Each application owns its sample workspace. Use the exact verified issuer and subject together for every private read and write, including lookups by ID. Seed fictional data, enforce quotas, keep writes isolated and prevent real-world effects. Test cross-account denial, scope changes, expiry, renewal and revocation with disposable identities before enabling a host.
