import { authPaths, createAuthClient, type AuthEnvironment, type Session } from "@x-auth/client";

interface DemoConfig {
  name: string;
  otherName: string;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

type DemoEnvironment = AuthEnvironment & { OTHER_ORIGIN?: string };

function page(demo: DemoConfig & {otherOrigin:string}, session: Session | undefined, interrupted = false): string {
  const content = interrupted
    ? `<p>Sign-in didn’t finish. No new session was started for this app.</p>
      <p><a class="button" href="/">Return to ${escapeHtml(demo.name)}</a></p>
      <p><a href="${authPaths.login}?prompt=login">Choose a Google account</a></p>`
    : session
    ? `<p>Signed in as <strong>${escapeHtml(session.name ?? session.email ?? session.sub)}</strong>.</p>
      <p><a href="/me">View session</a></p>
      <p><a href="${authPaths.login}?prompt=login">Choose a Google account</a></p>
      <form method="post" action="${authPaths.logout}"><button>Sign out of ${demo.name}</button></form>`
    : `<p><a class="button" href="${authPaths.login}">Sign in with x-auth</a></p>`;
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>${demo.name} · x-auth</title>
    <style>
      body { background: #f5f6fa; color: #202639; font: 17px/1.6 system-ui, sans-serif; margin: 0; padding: 8vh 1.25rem; }
      main { background: white; border: 1px solid #dfe2ec; border-radius: 18px; box-sizing: border-box; margin: 0 auto; max-width: 37rem; padding: 2rem; }
      h1 { line-height: 1.1; margin: 0 0 1rem; }
      a { color: #253d99; }
      button, .button { background: #253d99; border: 0; border-radius: 8px; color: white; cursor: pointer; display: inline-block; font: inherit; padding: 0.5rem 1rem; text-decoration: none; }
      nav { border-top: 1px solid #dfe2ec; margin-top: 1.75rem; padding-top: 1rem; }
    </style>
  </head>
  <body>
    <main>
      <h1>${demo.name}</h1>
      ${content}
      ${demo.otherOrigin ? `<nav><a href="${escapeHtml(demo.otherOrigin)}">Open ${escapeHtml(demo.otherName)}</a></nav>` : ""}
    </main>
  </body>
</html>`;
}

export function createDemo(config: DemoConfig) {
  return {
    async fetch(request: Request, env: DemoEnvironment): Promise<Response> {
      const other = env.OTHER_ORIGIN && URL.canParse(env.OTHER_ORIGIN) ? new URL(env.OTHER_ORIGIN) : null;
      const demo = { ...config, otherOrigin: other?.protocol === "https:" ? other.origin : "" };
      const headers = new Headers({
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        "Referrer-Policy": "same-origin",
        "X-Content-Type-Options": "nosniff",
        "Strict-Transport-Security": "max-age=31536000",
      });

      try {
        const auth = createAuthClient(env);
        const authResponse = await auth.handle(request);
        if (authResponse) {
          // Preserve the SDK status and transaction cleanup. Never reflect callback
          // parameters or send the callback URL as a referrer on the way back.
          if (authResponse.status === 400 && new URL(request.url).pathname === authPaths.callback) {
            headers.set("Content-Type", "text/html; charset=utf-8");
            headers.set("Referrer-Policy", "no-referrer");
            const interrupted = new Response(page(demo, undefined, true), authResponse);
            headers.forEach((value, name) => interrupted.headers.set(name, value));
            return interrupted;
          }
          return authResponse;
        }

        const url = new URL(request.url);
        if (url.origin !== new URL(env.APP_ORIGIN).origin) {
          return new Response("Invalid request origin.", { status: 400, headers });
        }
        if (url.pathname !== "/" && url.pathname !== "/me") {
          return new Response("Page not found.", { status: 404, headers });
        }
        if (request.method !== "GET") {
          headers.set("Allow", "GET");
          return new Response("Method not allowed.", { status: 405, headers });
        }

        const session = await auth.getSession(request);
        if (url.pathname === "/me") {
          return Response.json(session ?? { error: "Sign in first." }, { status: session ? 200 : 401, headers });
        }

        headers.set("Content-Type", "text/html; charset=utf-8");
        return new Response(page(demo, session), { headers });
      } catch {
        return new Response("The app could not handle this request.", { status: 500, headers });
      }
    },
  };
}
