import { authPaths, createAuthClient, type AuthEnvironment, type Session } from "@x-auth/client";
import { appPage, escapeHtml, identity, timeLeft } from "./page.ts";

interface DemoConfig {
  name: string;
  otherName: string;
  /** Gives the second app its own color. */
  second?: boolean;
}

type DemoEnvironment = AuthEnvironment & { OTHER_ORIGIN?: string };
type Demo = DemoConfig & { otherOrigin: string };

const brand = "XAuth example";
const switchAccount = `<a href="${authPaths.login}?prompt=login">Use a different Google account</a>`;

function homePage(demo: Demo, session: Session | undefined): string {
  const name = escapeHtml(demo.name), other = escapeHtml(demo.otherName);
  const openOther = (style: string) => demo.otherOrigin
    ? `<a class="button${style}" href="${escapeHtml(demo.otherOrigin)}/">Open ${other}</a>` : "";
  const body = session
    ? `${identity(session)}
<p>This ${name} session ends in ${timeLeft(session.expiresAt)}.${demo.otherOrigin ? ` ${other} keeps its own session, so signing out here won’t sign you out there.` : ""}</p>
<div class="actions">${openOther(" primary")}
<form method="post" action="${authPaths.logout}"><button class="button">Sign out of ${name}</button></form></div>
<div class="links">${switchAccount}<a href="/me">View session data</a></div>`
    : `<p>This example app uses XAuth for sign-in and keeps its own session.</p>
<div class="actions"><a class="button primary" href="${authPaths.login}">Sign in with XAuth</a>${openOther("")}</div>
${demo.otherOrigin ? `<div class="steps"><h2>Try single sign-on</h2><ol>
<li>Sign in to ${name}.</li>
<li>Open ${other} and choose Sign in. It reuses your XAuth sign-in, though you may need to approve access.</li>
<li>Sign out of one app. The other stays signed in.</li></ol></div>` : ""}`;
  return appPage({ app: demo.name, brand, second: demo.second, signedIn: !!session, body,
    heading: `${session ? "You’re signed in" : "Sign in"} to ${demo.name}` });
}

function interruptedPage(demo: Demo): string {
  return appPage({ app: demo.name, brand, second: demo.second, heading: "Sign-in didn’t finish",
    body: `<p>You may have canceled, declined access or waited too long. If you were already signed in to ${escapeHtml(demo.name)}, you still are.</p>
<div class="actions"><a class="button primary" href="${authPaths.login}">Try again</a><a class="button" href="/">Return to ${escapeHtml(demo.name)}</a></div>
<div class="links">${switchAccount}</div>` });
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
            const interrupted = new Response(interruptedPage(demo), authResponse);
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
          headers.set("Content-Type", "text/html; charset=utf-8");
          return new Response(appPage({ app: demo.name, brand, second: demo.second, heading: "Page not found",
            body: `<div class="actions"><a class="button primary" href="/">Return to ${escapeHtml(demo.name)}</a></div>` }), { status: 404, headers });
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
        return new Response(homePage(demo, session), { headers });
      } catch {
        return new Response("The app could not handle this request.", { status: 500, headers });
      }
    },
  };
}
