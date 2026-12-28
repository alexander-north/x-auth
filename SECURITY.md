# Security policy

## Reporting

Please use **Security → Report a vulnerability** on this repository for confidential reports when available. If private reporting is unavailable, open a public issue requesting a private contact channel without technical details. Do not post secrets, personal data, request dumps, screenshots of credentials or live callback URLs. For an issue with a hosted instance, contact that operator privately.

Use a disposable local instance and synthetic identities for testing. Include the affected revision, expected behavior, observed behavior and a minimal test where appropriate.

## Deployment boundaries

- This project is a release candidate. Track changes on the default branch and review updates before deploying. There is no independent certification or guaranteed support window.
- Configure an exact HTTPS origin and register only applications you control. Dynamic client registration is disabled. A public app admission policy admits any signed-in identity.
- Keep signing material, client credentials, deployment access and recovery keys separate. The public workflow uses read-only repository permissions and runs offline application tests. Never attach production secrets or deployment workflows to an untrusted checkout.
- The verified operator controls registrations and admission. Account deletion requires a fresh session, confirmation and a valid operator. Transfer responsibilities before deleting an operator or client owner. Passkeys use the issuer host and require user verification.
- Blocking an account or withdrawing access takes effect at the issuer immediately, including for issued access tokens. It cannot reach a session an application has already created.
- XAuth trusts Google for control of an email address and learns of changes only when someone signs in with Google. An account whose Google access has ended can use an enrolled passkey for up to 30 days after its last Google sign-in. Block the account to end access sooner.
- Responses ask browsers to use HTTPS for one year. Subdomains are not included.
- Application session revocation, role checks and safe local account linking remain application responsibilities. Never identify a returning account solely by email.
- Recheck the provider's code exchange and admission ordering on dependency upgrades. Review retention, cookie policies and the public policy pages for your actual deployment.

## Delegated APIs

Each dedicated OAuth client is trusted only for its linked resource and allowed scopes. Only register callbacks owned by the intended client. A public client ID identifies a registration. It does not authenticate the caller. Require a confidential client where a secret can be protected. Review the [validation contract](DELEGATION.md) before enabling API access.

A signed token can outlive issuer withdrawal. Check status on every protected request for immediate enforcement, fail closed on errors and keep the API responsible for ownership and action checks. Recheck PKCE ordering, resource binding, consent continuation, signing key selection and introspection when upgrading the provider.

Persistent access requires a dedicated client enabled for refresh and explicit consent to `offline_access`. Ordinary sign-out leaves those grants active. A refresh credential is single-use. A detected replay ends the connection. The issuer stores token digests and checks the original client, resource, subject, scopes, current admission and grant deadlines on renewal. Before a provider upgrade, verify its authorization-code and refresh digest format, rotation ordering, session handling and deletion behavior against the delegation tests. See [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14).

[Managed demo accounts](REVIEWER.md) are disabled by default. Each account is scoped to one delegated client and one API. Keep password verifiers private, require the interactive rate limiter, and bind private data to the verified issuer and subject. Reject the entire `reviewer_` namespace for website identities and sessions. Require agreement between the subject, approved API client and online account type for delegated access. Disconnect, rotate or disable one login independently through the dashboard. Check server-only session creation, hook dispatch and browser session isolation on Better Auth upgrades.
