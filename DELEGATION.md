# Delegated OAuth access

An API can let a client use a signed-in person's account for specific actions. Each API is explicitly linked to a website registration. XAuth uses that website's admission policy and the same public subject. The API owns user mapping, tenant isolation, ownership checks and the permissions required for each action.

## Register the API and client

1. Follow the [migration sequence](OPERATIONS.md#delegated-access-migration). Existing demo connections require a [staged upgrade](OPERATIONS.md#managed-demo-accounts) before migration 0011. Keep the existing website registration, issuer, keys and callbacks. The website must use public subjects, as created by the dashboard.
2. Add the following property under `vars` in your private Worker configuration. Substitute the actual website client ID from **Applications**. Leave the property unset to keep delegation disabled. The demo always disables it.

```json
{
  "DELEGATED_APIS": [
    {
      "resource": "https://cookbook.example.com/api/mcp",
      "name": "Cookbook API",
      "websiteClientId": "example-website-client",
      "permissions": {
        "recipes.read": "Read your private recipes",
        "recipes.write": "Save private copies and edit your drafts"
      }
    }
  ]
}
```

3. In **Operations → API connections**, choose **Cookbook API**. Register a dedicated client such as **Example Assistant**, the exact callback `https://client.example.org/connect`, allowed scopes `recipes.read recipes.write` and the agreed authentication method. The callback must be under the intended client's control. Use canonical HTTPS URIs without credentials, wildcards, queries or fragments. Register the API on a separate origin from the issuer. A trailing slash changes the resource.
4. For a persistent connection, check **Allow refresh tokens with explicit offline consent** at registration. Keep `offline_access` out of the API permissions map and the registration's API scopes field. The checkbox adds that scope and the refresh grant to the dedicated client. Older registrations retain their original capabilities.
5. Configure the client with the returned ID and, for confidential clients, its one-time secret. Use `client_secret_basic` or `client_secret_post` for a confidential client, or `none` for a public client. S256 PKCE is mandatory for all three. Register separate clients for different APIs, environments or callbacks. A client can be restricted to a subset of the API's permissions. Disable a client on the dashboard to end its connections. Register a replacement to restore access.

For ChatGPT, use a predefined client and copy the exact redirect and authentication method from the integration setup privately. Dynamic registration and client metadata URL registration are disabled. Enable refresh at registration, then verify that the host requests `offline_access` and replaces each refresh token. If the app cached older discovery metadata, follow [OpenAI's custom MCP setup guidance](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) to refresh its configuration. Test the actual host's scope request before launch. XAuth publishes API scopes in OAuth discovery and preserves the website's separate OpenID discovery. Clients that automatically add identity scopes must use the API-only flow. This flow does not support email-based workspace domain checks. See [OpenAI authentication](https://developers.openai.com/plugins/build/auth).

## Discovery and client flow

For issuer `https://auth.example.com/api/auth`, fetch [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html) metadata at `https://auth.example.com/.well-known/oauth-authorization-server/api/auth`. Check the exact issuer against trusted configuration. Use the advertised authorization, token and JWKS endpoints. Never derive trust from an incoming JWT or follow a token request redirect.

| Step | Requirements |
| --- | --- |
| Authorize | GET `/api/auth/oauth2/authorize` with `response_type=code`, dedicated `client_id`, exact `redirect_uri`, one `resource`, space-separated `scope`, fresh session-bound `state`, `code_challenge` and `code_challenge_method=S256`. |
| Consent | For persistent access start with `recipes.read offline_access`. To save, request `recipes.read recipes.write offline_access`. Omit `offline_access` for a single five-minute token. Each approval replaces this client's previous grant for that person. Denial returns `access_denied` and preserves any existing grant. |
| Callback | Check both `state` and `iss`, including on denial. Consume the transaction once. Never log codes, callbacks, credentials or tokens. |
| Exchange | POST a URL-encoded form to `/api/auth/oauth2/token` with `grant_type=authorization_code`, `code`, the same `resource` and `redirect_uri`, and the original `code_verifier`. Authenticate using the registered method. Public clients send `client_id`. Omit `scope` at exchange. |
| Response | Codes live up to ten minutes. The response contains a Bearer access token, its granted scopes and a 300-second lifetime. An approved `offline_access` request also returns a rotating refresh token. Neither flow issues an ID token. |

The API must keep the same canonical resource URI throughout [resource indication](https://www.rfc-editor.org/rfc/rfc8707.html), metadata and audience checks. Request only the configured API scopes and, if needed, `offline_access`. The Google sign-in request stays limited to identity scopes.

## Renew a connection

After the initial approval, the client can obtain new five-minute access tokens without a browser or another consent prompt. Send a URL-encoded POST to the discovered token endpoint with the same client authentication as the original exchange.

| Field | Value |
| --- | --- |
| `grant_type` | `refresh_token` |
| `refresh_token` | The latest refresh token, stored securely by the client |
| `resource` | `https://cookbook.example.com/api/mcp`. If omitted on refresh only, the issuer uses the single resource bound to the original code. |
| `client_id` | The registered ID for public and `client_secret_post` clients. For Basic authentication use the Authorization header. |

Omit `scope` to retain the exact approved permissions. A refresh cannot change permissions or target another API. Only a fresh authorization can add permissions. The API must never accept a refresh token as a bearer credential.

- Serialize refreshes per connection. Atomically store both replacement credentials and discard both old ones. The online check recognizes only the latest access token. Reuse of a rotated refresh token ends the connection, including its current access token. If a response is lost, reconnect with fresh state, S256 PKCE and consent. Avoid retrying a spent credential.
- Each successful renewal resets the **30-day inactivity** window. Access-token use alone does not reset it. The connection ends **90 days from approval** at the latest. XAuth refuses a renewal if its five-minute access token would outlive that deadline. Reconnect on `invalid_grant`.
- Signing out of the website or ending the browser's XAuth session leaves explicitly approved offline connections in place. Access without `offline_access` remains tied to the issuing session. Only grant continuing access to trusted clients.

## Validate every API request

Use an [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) resource-server validator with trusted discovery. The following example uses `oauth4webapi` 3.8.9. Pass the original HTTPS request and the verified authorization-server metadata. Validate the metadata URLs against your issuer before use. Refresh cached keys on an unknown key ID. The issuer provisions an RS256 signing key on first use and keeps website ID tokens on EdDSA.

```ts
import * as oauth from 'oauth4webapi'

const issuer = 'https://auth.example.com/api/auth'
const resource = 'https://cookbook.example.com/api/mcp'
const allowedClients = new Set(['example-assistant-client'])
// Empty by default. Enable a specific registered client only after isolating demo data.
const demoClients = new Set<string>()

async function authorize(as: oauth.AuthorizationServer, request: Request) {
  if (as.issuer !== issuer || as.jwks_uri !== issuer + '/jwks') throw Error('Untrusted issuer')
  const claims = await oauth.validateJwtAccessToken(as, request, resource, {
    signingAlgorithms: ['RS256'], [oauth.clockTolerance]: 0
  })
  if (claims.aud !== resource || !claims.sub || !allowedClients.has(claims.client_id) ||
      !claims.jti || typeof claims.scope !== 'string' || claims.exp - claims.iat > 300 ||
      claims.iat > Math.floor(Date.now() / 1000)) throw Error('Invalid access token')

  const response = await fetch(issuer + '/oauth2/status', {
    method: 'POST', redirect: 'manual', cache: 'no-store', signal: AbortSignal.timeout(5000),
    headers: {Authorization: request.headers.get('Authorization')!},
    body: new URLSearchParams({resource})
  })
  if (!response.ok || response.redirected) throw Error('Unconfirmed grant')
  const status = await response.json() as {active?: unknown, account_type?: unknown}
  if (status.active !== true) throw Error('Inactive grant')
  const demo = claims.sub.startsWith('reviewer_')
  if (demo) {
    if (!/^reviewer_[0-9a-f]{32}$/.test(claims.sub) || status.account_type !== 'reviewer' ||
        !demoClients.has(claims.client_id)) throw Error('Demo access denied')
  } else if (status.account_type !== 'user') throw Error('Invalid account type')
  return {issuer, sub: claims.sub, demo, scopes: new Set(claims.scope.split(' '))}
}
```

The validator checks the signature, access-token type (`at+jwt`), issuer, audience, expiration and required claims. Reject ID tokens and website cookies. Resolve the website account by exact `(iss, sub)` only. Never link by email. For this example require read for viewing, **both** read and write for saving, and deny publishing and deletion. Always check the owner and tenant separately.

The XAuth-specific `delegated_status_endpoint` accepts the bearer token over HTTPS and one form field, `resource`. It returns `{"active":true,"account_type":"user"}` for ordinary access, `{"active":true,"account_type":"reviewer"}` for a [managed demo account](REVIEWER.md) or `{"active":false}` for inactive access. Before enabling demo accounts, enforce the account type and subject checks in that guide. Do not cache success. Reject failures, timeouts, redirects and malformed results. The API needs no OAuth client secret. Use this endpoint for API enforcement even after sign-out. The provider's generic introspection of a JWT that contains a session ID can report it inactive once that session ends.

People can end individual connections at **My account → API connections**. Website logout rules are unchanged. Revoking a connection, blocking an account, disabling the client, replacing a grant or withdrawing website access ends renewal and online authorization. Clients can also revoke the current refresh credential at the discovered revocation endpoint with `token_type_hint=refresh_token`. Sending a signed JWT to that endpoint does not revoke it. An offline consumer can continue accepting a withdrawn token for its remaining lifetime, at most **five minutes plus configured clock tolerance**. Require the online check for immediate enforcement.

## MCP server responsibilities

Serve protected-resource metadata at `https://cookbook.example.com/.well-known/oauth-protected-resource/api/mcp` and point to it in the `WWW-Authenticate` Bearer challenge. The cookbook publishes this document.

```json
{
  "resource": "https://cookbook.example.com/api/mcp",
  "authorization_servers": ["https://auth.example.com/api/auth"],
  "scopes_supported": ["recipes.read", "recipes.write"]
}
```

Respond with 401 for missing, expired or invalid tokens. For insufficient scope use 403 and a Bearer `insufficient_scope` challenge naming the required scopes. Advertise the minimum API scopes per tool and enforce them server-side on every call. Keep `offline_access` out of protected-resource metadata, challenges and tool permissions. It authorizes renewal only. Never forward these tokens to other services. Follow [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) and the host's tool challenge format.

Run `node --experimental-strip-types --test test/delegation.test.mjs` with Node 24 for the disposable two-resource exercise.
