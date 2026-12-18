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
- Cleanup removes at most 500 expired records per table per run. This covers sessions, tokens, verification records and client assertions. Audit entries and revoked invitations expire after 30 days, pending requests after 90 days. Recheck a backlog after the next run.
- The example limits are 20 interactive or 180 protocol requests per minute per connecting IP and action, per Cloudflare location. Throttling events are sampled. Limits are approximate. Review shared egress and namespace IDs before deploying. Body size is capped at 64 KiB.
- For changes, apply forward migrations first, deploy the compatible Worker and verify private sign-in and denial. Keep a known-good Worker version for rollback. Rolling back code cannot undo a deletion.

## Using an existing recovery key

When moving an existing deployment, set `XAUTH_RECOVERY_DIR` in the operator's PowerShell session to the absolute directory containing the original `recovery.dpapi` file. Both key generation and recovery use that directory. The default remains `%LOCALAPPDATA%\XAuthRecovery`. Check that the original file exists before running `ops/key.ps1`, which creates a new key if the file is missing. Compare the public key with the existing maintenance binding, then rehearse recovery before deploying. Keep the original Windows profile and do not put key material in the repository or CI.

## Recovery rehearsal

The first successful inventory of each UTC month is retained with the preceding eleven months. It includes profiles, provider links, selected registration fields, admission rules, grants and invitations. Sessions, secrets, signing keys, passkeys, tokens and consents are excluded. The archive shares the provider account and has a single-row plaintext budget of 1.2 MB. Plan separate disaster recovery and larger storage as needed.

Run the following in PowerShell 7 under the recovery owner's Windows profile.

```powershell
npx.cmd wrangler d1 execute xauth-example-snapshots --config ops/wrangler.local.jsonc --remote --command "SELECT month,payload FROM snapshots ORDER BY month DESC LIMIT 1" --json | node ops/recover.mjs
```

The reader unwraps an AES key with RSA-OAEP and SHA-256, verifies the AES-GCM tag with the month as associated data, checks relationships in an isolated in-memory database and prints counts. It has no production write path. A successful rehearsal verifies the inventory only.

For a rebuild, recover into a separate environment. Check each provider link and client owner against current evidence. Reconcile subsequent deletions and revocations before any reuse. Leave all uncertain permissions denied. Issue fresh secrets, require sign-in and new passkey enrollment, and validate app-local identity mappings and session revocation before routing traffic to the replacement.
