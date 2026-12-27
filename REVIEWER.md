# Optional sample reviewer login

Leave `REVIEWER_ACCESS` unset unless a directory review needs a shared sample account. This adds a password and consent form to one delegated OAuth flow. It requires the existing delegated migrations and no new schema. Demo mode disables it.

## Prepare the application

1. Keep the website and any private test client intact. Use [delegated registration](DELEGATION.md) for a separate directory client with one exact HTTPS callback and the token authentication method confirmed by the host. Require S256 PKCE. Enable refresh only when needed. The website must allow public admission or explicitly grant this subject access.
2. Deploy the issuer's status response before requiring its new field at the API. Keep the reviewer secret unset until the API enforces the contract below. Check both regular clients first.
3. Keep public search, preview and copying on the normal catalog. For protected calls verify the JWT, audience, client, scopes, expiry and **uncached** status of this exact bearer token as in the delegation guide. Require `active === true`. Require `account_type === "reviewer"` for a verified `sub` matching `^reviewer_[0-9a-f]{32}$` and the pinned directory client. Require `account_type === "user"` for ordinary subjects outside the reserved `reviewer_` namespace. Reject missing, unknown or conflicting markers. Never infer reviewer privileges from a request field, email or client ID alone.
4. Use the existing owner key based on verified issuer and subject. Enforce it on each private read and write, including copies, edits, search and lookups by ID. Seed only fictional drafts for the sample owner. Apply normal quotas and keep writes private. Never link this subject to a website account or give it publishing or administrative powers. Everyone with the credentials shares these drafts. A later approval replaces the previous connection for that subject and client.

## Configure privately

Keep the existing `INTERACTIVE` rate limiter. Without it the reviewer form is unavailable. Budget for password verification in the Worker and monitor throttling. Use a password manager to generate a unique random ASCII password (24–128 characters, at least 128 bits of entropy). Compute its salted verifier offline with the pinned `hashPassword` from `better-auth/crypto`. Use a protected input channel and avoid command arguments, logs and files in the checkout.

Set a **secret** Worker binding named `REVIEWER_ACCESS` to a JSON string with these fields. Never put it in public configuration.

| Field | Value |
| --- | --- |
| `subject` | `reviewer_` followed by 16 fresh random bytes encoded as 32 lowercase hex characters. Reserve a new ID and check for collisions before first use. |
| `username` | Dedicated login of 3–80 ASCII letters, digits, periods, underscores or hyphens |
| `passwordHash` | Better Auth scrypt verifier only |
| `websiteClientId`, `clientId` | Website and directory OAuth client IDs respectively |
| `resource`, `redirectUri` | Exact registered API identifier and directory callback |
| `scopes` | Array of allowed permission names. For the cookbook example use `["recipes.read","recipes.write","offline_access"]` if all three are enabled. |

Start from the host's **Connect** action. Only an unexpired signed request for that client, callback, resource and scope set offers **Use the sample reviewer account**. Enter the sample credentials and choose **Sign in and allow access**, or deny. No external login or verification code is involved. The provider uses a short internal session for authorization code exchange. The browser receives no reviewer session cookie. The synthetic user has no linked sign-in account. A reviewer cannot manage an account or sign into a website.

The normal five-minute access token and optional rotating refresh grant apply. The user must approve `offline_access` explicitly. Client revocation ends the connection. Blocking the sample subject ends all its grants. Check that the host actually calls revocation on disconnect.

## Rotate or withdraw

Block the exact sample subject first in the operator dashboard once it exists. Verify the previous access token is inactive and refresh fails. Remove the binding to disable login, or replace it with a fresh verifier and unblock after rollout. Keep the subject to retain the sample drafts. The grant is bound to the entire secret, so even reformatting it requires new consent. Never restore an old secret, which could re-enable an unrevoked grant. Do not disable a shared directory client to withdraw just the reviewer.

Provide credentials only in the directory's private review fields. Keep the test cases and sample data available for re-review and update the private instructions after rotation. Before submitting, test public catalog access, private ownership across two accounts, rejection of foreign draft IDs, read-only and write consent, refresh rotation and revocation through the actual host.

For local verification use `npm test`, build the UI, then run `npx wrangler deploy --dry-run --config wrangler.jsonc --outdir .wrangler/smoke` and `node scripts/smoke.mjs`. These tests use disposable identities and local databases.
