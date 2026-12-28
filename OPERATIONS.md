# Operations and recovery

## Maintenance Worker

The issuer and the optional scheduled Worker share a primary D1 database. Only the scheduled Worker needs access to the second database. The issuer cannot decrypt archives. The example schedule runs every 15 minutes UTC. Without the maintenance Worker, automatic inventory backups and scheduled cleanup are unavailable.

1. Create a separate database with `npx wrangler d1 create xauth-example-snapshots`. Copy `ops/wrangler.jsonc` to `ops/wrangler.local.jsonc`. Give the Worker a unique name. Set `DB` to the same database as the issuer and `ARCHIVE` to the new database. The maintenance Worker has no HTTP route.
2. The included recovery tooling is for Windows with PowerShell 7 and Node 24. Run `pwsh -NoProfile -File ops/key.ps1` as the recovery owner. It creates or reopens a Windows CurrentUser DPAPI-protected key at `%LOCALAPPDATA%\XAuthRecovery\recovery.dpapi`. Only the base64 public SPKI is printed. Place that string in `vars.PUBLIC_KEY` in the local maintenance configuration. Never upload the private key.
3. From the project root, substitute the correct archive database name and run the following.

```sh
npx wrangler d1 migrations apply xauth-example-snapshots --remote --config ops/wrangler.local.jsonc
npx wrangler deploy --config ops/wrangler.local.jsonc
```

4. Check `/admin` after the next scheduled run. Verify backup and cleanup times and rehearse recovery. Retain the original profile and key for as long as any snapshot depends on them. Loss of the Windows profile or key can make retained backups unreadable.

## Data and alerts

- The dashboard reports server errors, repeated failures, sampled throttling, failed maintenance, cleanup backlogs, a missing current monthly snapshot and a stale cleanup heartbeat. Refresh for current status. No alerts are sent externally. A complete outage can make the dashboard unavailable.
- `/health` checks the Worker configuration and a database read. Check the external identity provider and a real application separately.
- Audit entries use a fixed event vocabulary and can include a subject, client, status, timestamp or opaque failure reference. The dashboard looks up names at read time. Avoid HTTP logging of credentials, callback URLs, IP addresses and request bodies.
- Cleanup removes at most 5,000 expired records per table per run. This covers sessions, tokens, verification records and client assertions. Audit entries and revoked invitations expire after 30 days, pending requests after 90 days. Recheck a backlog after the next run.
- The example limits are 20 interactive or 180 protocol requests per minute per client and action, per Cloudflare location. An IPv4 address or an IPv6 /64 network counts as one client. Request entries in the audit log are sampled per client and event at the `AUDIT_LIMIT` rate, so treat their counts as a minimum. Sign-ins, issued tokens and access changes are recorded in the database and never sampled. Limits are approximate. They do not stop a flood spread over many networks. Add Cloudflare rate limiting or WAF rules on the issuer hostname for that. Review shared egress and namespace IDs before deploying. Body size is capped at 64 KiB.
- For changes, apply forward migrations first, deploy the compatible Worker and verify private sign-in and denial. Keep a known-good Worker version for rollback. Rolling back code cannot undo a deletion.

## Upgrading to account controls

Migration `0005_account_controls` adds blocked accounts. Apply it before deploying either Worker. Sign-in, the dashboard and `/health` fail without the new table. The previous Worker version runs on the upgraded database, so it remains available for rollback. It does not offer the new controls, but the database continues to refuse sessions and tokens for blocked accounts.

After the upgrade, passkey users who have not signed in with Google for 30 days are asked to do so once. Existing sessions keep their current expiry. Operators need a sign-in within the last 15 minutes to make changes.

## Responding to a compromised account

1. Sign in again, open `/admin` and choose **Block account**. This ends issuer sessions and access tokens and refuses Google, passkeys and pending authorization codes.
2. End the sessions in each application. Local app sessions continue until they expire or the app revokes them.
3. Once the person has recovered their Google account, choose **Remove passkeys** if a device may be compromised, then **Unblock account**. Grants and invitations are unchanged by blocking, so review them first.

The dashboard cannot block the operator's own account. Remove or replace `ADMIN_USER_ID` using Wrangler if that account is compromised.

## Using an existing recovery key

When moving an existing deployment, set `XAUTH_RECOVERY_DIR` in the operator's PowerShell session to the absolute directory containing the original `recovery.dpapi` file. Both key generation and recovery use that directory. The default remains `%LOCALAPPDATA%\XAuthRecovery`. Check that the original file exists before running `ops/key.ps1`, which creates a new key if the file is missing. Compare the public key with the existing maintenance binding, then rehearse recovery before deploying. Keep the original Windows profile and do not put key material in the repository or CI.

## Recovery rehearsal

The first successful inventory of each UTC month is retained with the preceding eleven months. It includes profiles, provider links, selected registration fields, admission rules, grants, invitations and blocked accounts. Sessions, secrets, signing keys, passkeys, tokens and consents are excluded. The archive shares the provider account and has a single-row plaintext budget of 1.2 MB. Plan separate disaster recovery and larger storage as needed.

Run the following in PowerShell 7 under the recovery owner's Windows profile.

```powershell
npx.cmd wrangler d1 execute xauth-example-snapshots --config ops/wrangler.local.jsonc --remote --command "SELECT month,payload FROM snapshots ORDER BY month DESC LIMIT 1" --json | node ops/recover.mjs
```

The reader unwraps an AES key with RSA-OAEP and SHA-256, verifies the AES-GCM tag with the month as associated data, checks relationships in an isolated in-memory database and prints counts. It has no production write path. A successful rehearsal verifies the inventory only.

For a rebuild, recover into a separate environment. Check each provider link and client owner against current evidence. Reconcile subsequent deletions and revocations before any reuse. Leave all uncertain permissions denied. Issue fresh secrets, require sign-in and new passkey enrollment, and validate app-local identity mappings and session revocation before routing traffic to the replacement.

## Delegated access migration

Apply `0006_delegation.sql` and `0007_delegated_refresh.sql` in order before upgrading the issuer and maintenance Workers. The latter keeps existing grants tied to their browser sessions and enables separately approved offline grants to survive sign-out. It adds the access and grant deadlines, links a grant to its refresh token family, and propagates withdrawal between the provider and XAuth. No existing credential gains renewable access. The scheduled job clears expired rows in batches. The recovery inventory excludes grants, tokens and API links. Recover the private resource configuration separately, register new dedicated clients and reconnect. The live demo keeps delegation disabled.

Leave `DELEGATED_APIS` unset until you have reviewed the [API registrations and validation policy](DELEGATION.md). To retire an API, disable its clients in the dashboard before removing its configuration. This also ends their grants. For rollback, first stop accepting new API requests at the resource, disable the clients and remove the configuration. Leave both migrations in place. Disable any clients with refresh permission before rolling back to an issuer that does not understand renewable grants. Previously issued JWTs can remain valid offline for five minutes plus any validator clock tolerance.

### Managed demo accounts

Apply `0008_reviewers.sql`, `0009_demo_accounts.sql` and `0010_demo_proof.sql` in order before upgrading the issuer. Migration 0009 adds optional descriptions and expiry, creates missing unverified identity records for previously provisioned logins and prevents enrollment of providers and passkeys for reserved subjects. It grants no permissions. Existing grants, subjects, credentials and deadlines stay intact. If the issuer still uses a JSON policy, [finish the import on the previous release](REVIEWER.md#upgrade-an-existing-single-reviewer) before upgrading.

Only `REVIEWER_ACCESS=managed` enables demo accounts. Check health, discovery and status on an existing connection without starting another authorization for that account. Test fresh approval with a separate disposable identity. Check withdrawal and renewal at the actual API. Keep the live demo in its own database with delegation disabled.

Migration 0010 adds a nullable proof without changing a grant ID or its refresh family. During rollout, the issuer also writes the previous ID format. The temporary delegated_previous_writer trigger clears a stale proof if a previous issuer replaces the ID on a new approval. Existing revocation triggers remain in force. Existing demo connections upgrade automatically on successful exchange. Verify a second renewal and check for outstanding grants with the query below. Let unused approvals expire or renew through their existing client. Never edit grant IDs or update accounts to backfill proofs. Both operations revoke access.

```sql
SELECT count(*) AS pending FROM delegated_grants
WHERE subject GLOB 'reviewer_*' AND demo_proof IS NULL
  AND expires > unixepoch() AND max_expires > unixepoch();
```

The recovery inventory can include synthetic user records and explicit admission grants. It omits the demo account table, password verifiers and delegated connections. Keep operator records securely and review subject ownership before any recovery.

Before rolling back to a Worker that ignores expiry, disable all time-limited demo accounts and verify inactivity. For rollback across the managed-account boundary, disable affected accounts, verify revocation and remove the binding first. Leave the schema installed. Never restore a superseded legacy secret.
