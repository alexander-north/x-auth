# Delegated OAuth access

An API can let a client use a signed-in person's account for specific actions. Each API is explicitly linked to a website registration. XAuth uses that website's admission policy and the same public subject. The API owns user mapping, tenant isolation, ownership checks and the permissions required for each action.

## Register the API and client

1. Apply [migration 0006](OPERATIONS.md#delegated-access-migration) before upgrading both Workers. Keep the existing website registration, issuer, keys and callbacks. The website must use public subjects, as created by the dashboard.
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
4. Configure the client with the returned ID and, for confidential clients, its one-time secret. Use `client_secret_basic` or `client_secret_post` for a confidential client, or `none` for a public client. S256 PKCE is mandatory for all three. Register separate clients for different APIs, environments or callbacks. A client can be restricted to a subset of the API's permissions. Disable a client on the dashboard to end its connections. Register a replacement to restore access.

For ChatGPT, use a predefined client and copy the exact redirect and authentication method from the integration setup privately. Dynamic registration and client metadata URL registration are disabled. Test the actual host's scope request before launch. XAuth publishes API scopes in OAuth discovery and preserves the website's separate OpenID discovery. Clients that automatically add identity scopes must use the API-only flow. This flow does not support email-based workspace domain checks. See [OpenAI authentication](https://developers.openai.com/plugins/build/auth).

## Discovery and client flow

For issuer `https://auth.example.com/api/auth`, fetch [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html) metadata at `https://auth.example.com/.well-known/oauth-authorization-server/api/auth`. Check the exact issuer against trusted configuration. Use the advertised authorization, token and JWKS endpoints. Never derive trust from an incoming JWT or follow a token request redirect.

| Step | Requirements |
| --- | --- |
| Authorize | GET `/api/auth/oauth2/authorize` with `response_type=code`, dedicated `client_id`, exact `redirect_uri`, one `resource`, space-separated `scope`, fresh session-bound `state`, `code_challenge` and `code_challenge_method=S256`. |
| Consent | Start with `recipes.read`. To save, request `recipes.read recipes.write`. Each approval replaces this client's previous grant for that person. Denial returns `access_denied` and preserves any existing grant. |
| Callback | Check both `state` and `iss`, including on denial. Consume the transaction once. Never log codes, callbacks, credentials or tokens. |
| Exchange | POST a URL-encoded form to `/api/auth/oauth2/token` with `grant_type=authorization_code`, `code`, the same `resource` and `redirect_uri`, and the original `code_verifier`. Authenticate using the registered method. Public clients send `client_id`. Omit `scope` at exchange. |
| Reconnect | Codes live up to ten minutes. The response contains a Bearer access token, its granted scopes and a 300-second lifetime. There is no ID token or refresh token. After expiry or withdrawal, start a new authorization with fresh state, PKCE and explicit consent. |

The API must keep the same canonical resource URI throughout [resource indication](https://www.rfc-editor.org/rfc/rfc8707.html), metadata and audience checks. Request only the configured API scopes. The Google sign-in request stays limited to identity scopes.

## Validate every API request

Use an [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) resource-server validator with trusted discovery. The following example uses `oauth4webapi` 3.8.9. Pass the original HTTPS request and the verified authorization-server metadata. Validate the metadata URLs against your issuer before use. Refresh cached keys on an unknown key ID. The issuer provisions an RS256 signing key on first use and keeps website ID tokens on EdDSA.

```ts
import * as oauth from 'oauth4webapi'

const issuer = 'https://auth.example.com/api/auth'
const resource = 'https://cookbook.example.com/api/mcp'
const allowedClients = new Set(['example-assistant-client'])

async function authorize(as: oauth.AuthorizationServer, request: Request) {
  if (as.issuer !== issuer || as.jwks_uri !== issuer + '/jwks') throw Error('Untrusted issuer')
  const claims = await oauth.validateJwtAccessToken(as, request, resource, {
    signingAlgorithms: ['RS256'], [oauth.clockTolerance]: 0
  })
  if (claims.aud !== resource || !claims.sub || !allowedClients.has(claims.client_id) ||
      !claims.jti || typeof claims.scope !== 'string' || claims.exp - claims.iat > 300 ||
      claims.iat > Math.floor(Date.now() / 1000)) throw Error('Invalid access token')

  const response = await fetch(issuer + '/oauth2/status', {
    method: 'POST', redirect: 'error', cache: 'no-store',
    headers: {Authorization: request.headers.get('Authorization')!},
    body: new URLSearchParams({resource})
  })
  if (!response.ok || (await response.json() as {active?: boolean}).active !== true)
    throw Error('Inactive or unconfirmed grant')
  return {issuer, sub: claims.sub, scopes: new Set(claims.scope.split(' '))}
}
```

The validator checks the signature, access-token type (`at+jwt`), issuer, audience, expiration and required claims. Reject ID tokens and website cookies. Resolve the website account by exact `(iss, sub)` only. Never link by email. For this example require read for viewing, **both** read and write for saving, and deny publishing and deletion. Always check the owner and tenant separately.

The XAuth-specific `delegated_status_endpoint` accepts the bearer token over HTTPS and one form field, `resource`. It returns only `{"active":true}` or `{"active":false}` for well-formed checks. Do not cache success. Reject failures, timeouts, redirects and malformed results. The API needs no OAuth client secret. Confidential clients can also use authenticated introspection for their own tokens.

People can end individual connections at **My account → API connections**. Website logout rules are unchanged. Ending the issuing XAuth session, blocking, disabling the client, replacing a grant or withdrawing website access ends online authorization. Use the account controls for revocation. The provider's generic token revocation endpoint does not revoke signed JWTs. An offline consumer can continue accepting a withdrawn token for its remaining lifetime, at most **five minutes plus configured clock tolerance**. Require the online check for immediate enforcement.

## MCP server responsibilities

Serve protected-resource metadata at `https://cookbook.example.com/.well-known/oauth-protected-resource/api/mcp` and point to it in the `WWW-Authenticate` Bearer challenge. The cookbook publishes this document.

```json
{
  "resource": "https://cookbook.example.com/api/mcp",
  "authorization_servers": ["https://auth.example.com/api/auth"],
  "scopes_supported": ["recipes.read", "recipes.write"]
}
```

Respond with 401 for missing, expired or invalid tokens. For insufficient scope use 403 and a Bearer `insufficient_scope` challenge naming the required scopes. Advertise the minimum scopes per tool and enforce them server-side on every call. Never forward these tokens to other services. Follow [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) and the host's tool challenge format.

Run `node --experimental-strip-types --test test/delegation.test.mjs` with Node 24 for the disposable two-resource exercise.
