import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { authPaths, createAuthClient } from "../src/index.ts";
import { createCookieCodec, sessionCookie, transactionCookie } from "../src/cookies.ts";

const issuer = "https://auth.example.com/api/auth";
const firstOrigin = "https://app-a.example.com";
const secondOrigin = "https://app-b.example.org";
const secret = Buffer.alloc(32, 17).toString("base64url");
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "test", alg: "RS256", use: "sig" };
const code = "test-authorization-code";

function makeIdToken(claims) {
  const part = (object) => Buffer.from(JSON.stringify(object)).toString("base64url");
  const input = `${part({ alg: "RS256", kid: jwk.kid })}.${part(claims)}`;
  return `${input}.${sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url")}`;
}

function createFixture({ origin = firstOrigin, clientId = "demo-a", tokenClaims = {}, badSignature = false, basePath, authorizeSession } = {}) {
  const env = {
    ISSUER: issuer,
    APP_ORIGIN: origin,
    CLIENT_ID: clientId,
    CLIENT_SECRET: "test-client-secret",
    SESSION_SECRET: secret,
  };
  let authorize;
  let tokenRequests = 0;
  let jwksRequests = 0;
  const endpoint = (path) => issuer + path;

  const client = createAuthClient(env, {
    authorizeSession, basePath,
    async fetch(input, init) {
      const request = new Request(input, init);
      if (request.url === endpoint("/.well-known/openid-configuration")) {
        return Response.json({
          issuer,
          authorization_endpoint: endpoint("/oauth2/authorize"),
          token_endpoint: endpoint("/oauth2/token"),
          jwks_uri: endpoint("/jwks"),
          id_token_signing_alg_values_supported: ["RS256"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      if (request.url === endpoint("/jwks")) {
        jwksRequests++;
        return Response.json({ keys: [jwk] });
      }

      assert.equal(request.url, endpoint("/oauth2/token"));
      tokenRequests++;
      assert.equal(request.method, "POST");
      const authorization = request.headers.get("Authorization");
      assert.ok(authorization.startsWith("Basic "));
      const credentials = Buffer.from(authorization.slice(6), "base64").toString();
      assert.deepEqual(credentials.split(":").map(decodeURIComponent), [clientId, env.CLIENT_SECRET]);
      const body = new URLSearchParams(await request.text());
      assert.equal(body.get("grant_type"), "authorization_code");
      assert.equal(body.get("code"), code);
      assert.equal(body.get("redirect_uri"), origin + authPaths.callback);
      assert.equal(
        createHash("sha256").update(body.get("code_verifier")).digest("base64url"),
        authorize.searchParams.get("code_challenge"),
      );

      const now = Math.floor(Date.now() / 1000);
      let idToken = makeIdToken({
        iss: issuer,
        sub: "member-123",
        aud: clientId,
        iat: now,
        exp: now + 300,
        nonce: authorize.searchParams.get("nonce"),
        email: "member@example.test",
        email_verified: true,
        ...tokenClaims,
      });
      if (badSignature) idToken = idToken.slice(0, idToken.lastIndexOf(".") + 1) + "AAAA";
      return Response.json({ token_type: "Bearer", access_token: "test-access-token", id_token: idToken });
    },
  });

  return {
    client,
    start: async (returnTo = "/") => {
      const url = new URL(authPaths.login, origin);
      url.searchParams.set("returnTo", returnTo);
      const response = await client.handle(new Request(url));
      assert.equal(response.status, 303);
      authorize = new URL(response.headers.get("Location"));
      const cookie = response.headers.getSetCookie()[0];
      return { authorize, cookie };
    },
    finish: (cookie, state = authorize.searchParams.get("state")) => {
      const url = new URL(authPaths.callback, origin);
      url.searchParams.set("code", code);
      url.searchParams.set("state", state);
      const headers = cookie ? { Cookie: cookie.split(";")[0] } : {};
      return client.handle(new Request(url, { headers }));
    },
    session: (cookie, targetOrigin = origin) =>
      client.getSession(new Request(targetOrigin + "/me", { headers: { Cookie: cookie.split(";")[0] } })),
    counts: () => ({ tokenRequests, jwksRequests }),
  };
}

function assertHostCookie(cookie, name) {
  assert.ok(cookie.startsWith(name + "="));
  assert.match(cookie, /; Path=\/; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax$/);
}

test("authorization code flow uses PKCE, state, nonce, signature verification and a local session", async () => {
  const fixture = createFixture();
  const { authorize, cookie } = await fixture.start("/me?tab=one");
  assert.equal(authorize.origin, new URL(issuer).origin);
  assert.equal(authorize.searchParams.get("client_id"), "demo-a");
  assert.equal(authorize.searchParams.get("response_type"), "code");
  assert.equal(authorize.searchParams.get("scope"), "openid profile email");
  assert.equal(authorize.searchParams.get("redirect_uri"), firstOrigin + authPaths.callback);
  assert.equal(authorize.searchParams.get("code_challenge_method"), "S256");
  assert.ok(authorize.searchParams.get("state"));
  assert.ok(authorize.searchParams.get("nonce"));
  assertHostCookie(cookie, transactionCookie);
  assert.ok(!cookie.includes(authorize.searchParams.get("nonce")));

  const callback = await fixture.finish(cookie);
  assert.equal(callback.status, 303);
  assert.equal(callback.headers.get("Location"), firstOrigin + "/me?tab=one");
  assert.equal(callback.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(fixture.counts(), { tokenRequests: 1, jwksRequests: 1 });
  const cookies = callback.headers.getSetCookie();
  assert.match(cookies[0], new RegExp(`^${transactionCookie}=; .*Max-Age=0;`));
  assertHostCookie(cookies[1], sessionCookie);
  assert.ok(!cookies[1].includes("test-access-token"));

  const session = await fixture.session(cookies[1]);
  assert.equal(session.issuer, issuer);
  assert.equal(session.sub, "member-123");
  assert.equal(session.email, "member@example.test");
  assert.equal(session.emailVerified, true);
  assert.ok(session.expiresAt > Date.now() / 1000);
});

test("a missing transaction or mismatched state stops before exchanging the code", async () => {
  const fixture = createFixture();
  const { cookie } = await fixture.start();
  assert.equal((await fixture.finish()).status, 400);
  assert.equal((await fixture.finish(cookie, "wrong-state")).status, 400);
  assert.deepEqual(fixture.counts(), { tokenRequests: 0, jwksRequests: 0 });
});

test("invalid ID token claims or signature cannot create a session", async (t) => {
  const cases = [
    ["nonce", { tokenClaims: { nonce: "wrong-nonce" } }],
    ["audience", { tokenClaims: { aud: "wrong-client" } }],
    ["issuer", { tokenClaims: { iss: "https://other.example.test" } }],
    ["signature", { badSignature: true }],
  ];
  for (const [label, options] of cases) {
    await t.test(label, async () => {
      let calls = 0;
      const fixture = createFixture({ ...options, authorizeSession: async () => { calls++; return true; } });
      const { cookie } = await fixture.start();
      const response = await fixture.finish(cookie);
      assert.equal(response.status, 400);
      assert.equal(calls, 0);
      assert.deepEqual(fixture.counts(), { tokenRequests: 1, jwksRequests: label === "signature" ? 1 : 0 });
      assert.equal(response.headers.getSetCookie().length, 1);
      assert.match(response.headers.getSetCookie()[0], new RegExp(`^${transactionCookie}=; .*Max-Age=0;`));
    });
  }
});

test("website sessions reject delegated identities and malformed account keys, including sealed cookies", async (t) => {
  const codec = createCookieCodec(secret, [firstOrigin, issuer, "demo-a"]);
  for (const [label, claims] of [
    ["managed demo", { sub: "reviewer_" + "a".repeat(32) }],
    ["reserved namespace", { sub: "reviewer_unrecognized" }],
    ["empty", { sub: "" }],
    ["whitespace", { sub: "   " }],
    ["missing", { sub: undefined }],
    ["non-string", { sub: 42 }],
    ["too long", { sub: "a".repeat(256) }],
    ["wrong issuer", { iss: issuer + "/" }],
  ]) {
    await t.test(label, async () => {
      let calls = 0;
      const fixture = createFixture({
        tokenClaims: claims,
        authorizeSession: async () => { calls++; return true; },
      });
      const { cookie } = await fixture.start();
      const response = await fixture.finish(cookie);
      assert.equal(response.status, 400);
      assert.equal(calls, 0);
      const cookies = response.headers.getSetCookie();
      assert.equal(cookies.length, 1);
      assert.match(cookies[0], new RegExp(`^${transactionCookie}=; .*Max-Age=0;`));

      const sealed = await codec.seal(sessionCookie, {
        issuer: claims.iss ?? issuer,
        sub: "sub" in claims ? claims.sub : "member-123",
        expiresAt: Math.floor(Date.now() / 1000) + 600,
      });
      assert.equal(await fixture.session(`${sessionCookie}=${sealed}`), undefined);
    });
  }
});

test("authorizeSession receives the verified identity once before local session issuance", async () => {
  const seen = [];
  const fixture = createFixture({
    async authorizeSession(session) {
      seen.push(session);
      return session.issuer === issuer && session.sub === "member-123";
    },
  });
  const { cookie } = await fixture.start("/me");
  const response = await fixture.finish(cookie);
  assert.equal(response.status, 303);
  assert.equal(response.headers.get("Location"), firstOrigin + "/me");
  const local = await fixture.session(response.headers.getSetCookie()[1]);
  assert.equal(seen.length, 1);
  assert.ok(Object.isFrozen(seen[0]));
  assert.deepEqual(seen[0], local);
});

test("authorizeSession fails closed and clears only the transaction", async (t) => {
  for (const [label, authorizeSession] of [
    ["denied", async () => false],
    ["truthy non-boolean", async () => "true"],
    ["rejected", async () => { throw new Error("private lookup failure"); }],
    ["synchronous exception", () => { throw new Error("private policy failure"); }],
  ]) {
    await t.test(label, async () => {
      const fixture = createFixture({ authorizeSession });
      const { cookie } = await fixture.start("/me");
      const response = await fixture.finish(cookie);
      assert.equal(response.status, 403);
      assert.equal(await response.text(), "Access denied.");
      assert.equal(response.headers.get("Location"), null);
      assert.equal(response.headers.get("Cache-Control"), "no-store");
      const cookies = response.headers.getSetCookie();
      assert.equal(cookies.length, 1);
      assert.match(cookies[0], new RegExp(`^${transactionCookie}=; .*Max-Age=0;`));
    });
  }
});

test("sessions stay on their app origin and reject altered or expired cookies", async () => {
  const first = createFixture();
  const second = createFixture({ origin: secondOrigin, clientId: "demo-b" });
  const { cookie: transaction } = await first.start("//example.test");
  const result = await first.finish(transaction);
  assert.equal(result.headers.get("Location"), firstOrigin + "/");
  const [, session] = result.headers.getSetCookie();
  assert.equal(await second.session(session, secondOrigin), undefined);
  assert.equal(await first.session(session, secondOrigin), undefined);

  const [field] = session.split(";");
  const position = field.indexOf(".") + 1;
  const altered = field.slice(0, position) + (field[position] === "A" ? "B" : "A") + field.slice(position + 1);
  assert.equal(await first.session(altered), undefined);
  const duplicate = new Request(firstOrigin + "/me", { headers: { Cookie: `${field}; ${field}` } });
  assert.equal(await first.client.getSession(duplicate), undefined);

  const codec = createCookieCodec(secret, [firstOrigin, issuer, "demo-a"]);
  const expired = await codec.seal(sessionCookie, { issuer, sub: "member-123", expiresAt: 1 });
  assert.equal(await first.session(`${sessionCookie}=${expired}`), undefined);

  const secondLogin = await second.start();
  const [, secondCookie] = (await second.finish(secondLogin.cookie)).headers.getSetCookie();
  assert.equal((await second.session(secondCookie)).sub, (await first.session(session)).sub);
});

test("logout requires a same-origin POST and clears only the app cookies", async () => {
  const { client } = createFixture();
  const url = firstOrigin + authPaths.logout;
  assert.equal((await client.handle(new Request(url))).status, 405);
  for (const origin of [undefined, secondOrigin]) {
    const headers = origin ? { Origin: origin } : {};
    assert.equal((await client.handle(new Request(url, { method: "POST", headers }))).status, 403);
  }
  const response = await client.handle(new Request(url, { method: "POST", headers: { Origin: firstOrigin } }));
  assert.equal(response.status, 303);
  assert.equal(response.headers.get("Location"), firstOrigin + "/");
  const cleared = response.headers.getSetCookie();
  assert.equal(cleared.length, 2);
  assertHostCookie(cleared[0], sessionCookie);
  assertHostCookie(cleared[1], transactionCookie);
  assert.ok(cleared.every((cookie) => cookie.includes("Max-Age=0")));
  assert.equal(await client.handle(new Request(firstOrigin + "/me")), undefined);
});

test("account selection and route prefix are explicit and constrained", async () => {
  const { client } = createFixture({ basePath: "/api/xauth" });
  assert.equal(client.paths.logout, "/api/xauth/logout");
  assert.equal(await client.handle(new Request(firstOrigin + authPaths.login)), undefined);
  const login = (query) => client.handle(new Request(firstOrigin + "/api/xauth/login" + query));
  const choice = new URL((await login("?prompt=login")).headers.get("Location"));
  assert.equal(choice.searchParams.get("redirect_uri"), firstOrigin + "/api/xauth/callback");
  assert.equal(choice.searchParams.get("prompt"), "login");
  const review = new URL((await login("?prompt=consent")).headers.get("Location"));
  assert.equal(review.searchParams.get("prompt"), "consent");
  const ordinary = new URL((await login("")).headers.get("Location"));
  assert.equal(ordinary.searchParams.has("prompt"), false);
  assert.equal((await login("?prompt=none")).status, 400);
  assert.equal((await login("?prompt=login&prompt=login")).status, 400);
  assert.throws(() => createFixture({ basePath: "//other.example" }), /base path/);
});
