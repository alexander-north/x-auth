import {offlinePermission} from './delegation.ts'
import {branding, type Branding} from './branding.ts'

export interface PageOptions {
  brand?: Branding;
  supportEmail?: string;
  demo?: boolean;
  delegation?: boolean;
  review?: string;
  workspace?: string;
  consent?: {
    proof: string;
    email: string;
    clientId: string;
    applicationName?: string;
    destination: string;
    scopes: string[];
    api?: {name:string,resource:string,permissions:Record<string,string>};
  };
  refusal?: {
    pending: boolean;
    email: string;
    applicationName?: string;
    switchAccount: string;
  };
}

const star = '<span class="star" aria-hidden="true"></span>';
const cross = "M6 8h9l19 24h-9zM24 8h10l-10 12-5-6zM6 32l10-12 5 6-5 6z";
// The XAuth mark belongs to the default brand. Renamed deployments get a neutral star.
const crossMark = `<svg class="mark" viewBox="4 6 32 28" aria-hidden="true"><path d="${cross}"/></svg>`;
const crossArt = `<svg class="signal-mark" viewBox="4 6 32 28"><path d="${cross}"/></svg>`;
const arrow = '<span aria-hidden="true">→</span>';
const scopeDescriptions: Record<string, string> = {
  openid: "Confirm your identity",
  profile: "Read your basic profile",
  email: "Read your email address",
};

function escapeHtml(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function status(id = "status"): string {
  return `<p class="status" id="${id}" role="status" aria-live="polite"></p>`;
}

function consentPage(consent: PageOptions["consent"], name: string, reviewer=false): string {
  if (!consent) {
    return `<h1>We couldn’t verify this request</h1>
      <p class="intro">Return to the app and start the sign-in process again.</p>
      <a class="button secondary" href="/">Back to ${name} ${arrow}</a>`;
  }

  const scopes = consent.scopes.map((scope) => {
    const description = scope==='offline_access'?offlinePermission:consent.api?.permissions[scope] ?? (Object.hasOwn(scopeDescriptions, scope) ? scopeDescriptions[scope] : scope);
    return `<li>${escapeHtml(description)}</li>`;
  }).join("");
  const application = consent.applicationName
    ? `<dt>App name</dt><dd>${escapeHtml(consent.applicationName)}</dd>`
    : "";

  const credentials = reviewer ? `<form id="review-login" method="post" data-proof="${escapeHtml(consent.proof)}">
    <label>Demo username<input name="username" required maxlength="80" autocomplete="username"></label>
    <label>Password<input type="password" name="password" required maxlength="128" autocomplete="current-password"></label>
    <div class="actions">
      <button type="submit" class="button primary" disabled>Sign in and allow access ${arrow}</button>
      <button type="button" class="button secondary" id="decline-review" disabled>Deny</button>
    </div>
  </form>` : ""
  return `<h1>${reviewer?'Demo account access':'Approve app access'}</h1>
    <p class="intro">${reviewer?'Use sample data only. Anyone sharing this login can see its data. This does not sign you into the website.':'Review the app and the information it wants to access.'}</p>
    <dl class="details"><dt>${reviewer?'Account':'Signed in as'}</dt><dd>${escapeHtml(consent.email)}</dd>${application}
      ${consent.api?`<dt>Destination API</dt><dd>${escapeHtml(consent.api.name)}<br>${escapeHtml(consent.api.resource)}</dd>`:''}
      <dt>App ID</dt><dd>${escapeHtml(consent.clientId)}</dd>
      <dt>You’ll return to</dt><dd>${escapeHtml(consent.destination)}</dd>
    </dl>
    ${consent.api?`<p>${consent.scopes.includes('offline_access')
      ?'This connection stays active after sign-out. It ends after 30 days without renewal or 90 days from approval.'
      :'Allow access for five minutes.'} This replaces the previous permissions for this connection. ${reviewer?'The demo account may expire sooner. Disconnect the app to revoke access.':'You can revoke access from your account.'}</p>`:''}
    ${scopes ? `<h2>Permissions</h2><ul class="permission-list">${scopes}</ul>` : ""}
    ${credentials || `<div class="actions">
      <button class="button primary" type="button" id="approve" data-proof="${escapeHtml(consent.proof)}" disabled>Allow access ${arrow}</button>
      <button class="button secondary" type="button" id="deny" disabled>Deny</button>
    </div>`}
    ${status()}`;
}

function refusalPage({ pending, email, applicationName, switchAccount }: NonNullable<PageOptions["refusal"]>): string {
  const app = applicationName ? escapeHtml(applicationName) : "this app";
  const [title, description] = pending
    ? ["Access pending", `Your administrator needs to approve this account before you can use ${app}. Once they have, sign in again from the app.`]
    : ["Access denied", `This account doesn’t have access to ${app}. Use a different account, or ask your administrator for access.`];
  return `<h1>${title}</h1>
    <p class="intro">${description}</p>
    <dl class="details"><dt>Signed in as</dt><dd>${escapeHtml(email)}</dd></dl>
    <a class="button ${pending ? "secondary" : "primary"}" href="${escapeHtml(switchAccount)}">Use a different account ${arrow}</a>`;
}

function pageContent({demo, delegation, workspace:host}: PageOptions, name: string, short: string) {
  const heading = name.startsWith(short + " ") ? short + "<br>" + name.slice(short.length + 1) : name;
  const workspace = demo && host && /^https:\/\/[a-z0-9.-]+$/.test(host)
    ? `<a class="button secondary" href="${host}/">Open Workspace ${arrow}</a>` : "";
  const note = '<p class="note">This demo uses your real Google account. Demo accounts are deleted after seven days of inactivity. <a href="/privacy">How your data is used</a></p>';
  return {
  "/": {
    title: demo ? "XAuth Live Demo" : name,
    body: demo ? `<h1>XAuth Live Demo</h1>
      <p class="intro">Sign in once, then move between two sample apps. You can also add a passkey and use it the next time you sign in.</p>
      <div class="actions"><a class="button primary" href="/login">Sign in ${arrow}</a>${workspace}</div>${note}` : `<h1>${heading}</h1>
      <p class="intro">Sign in with Google or a registered passkey to use connected ${short} apps. Review what each app can access and manage your sign-in sessions here.</p>
      <div class="actions">
        <a class="button primary" href="/login">Sign in ${arrow}</a>
        <a class="button secondary" href="/account">Manage account</a>
      </div>`,
  },
  "/login": {
    title: "Sign in",
    body: `<h1>Sign in</h1>
      <p class="intro">Choose the account you want to use. New ${short} app sign-ins in this browser will use it too.</p>
      <div class="actions">
        <button class="button primary" type="button" id="google-sign-in" disabled>Continue with Google ${arrow}</button>
        <button class="button secondary" type="button" id="use-key" hidden>Use a passkey</button>
      </div>
      ${status()}${demo ? note : ""}`,
  },
  "/account": {
    title: "Your account",
    body: `<h1>Your account</h1>
      <p class="intro">Manage your ${name} sessions here. Signing out leaves Google and connected apps signed in. Sign out of each app separately.</p>
      <div id="account-content" hidden>
        ${workspace}
        <section class="account-section" aria-labelledby="profile-heading">
          <h2 id="profile-heading">Profile</h2>
          <dl class="details">
            <dt>Name</dt><dd id="profile-name"></dd>
            <dt>Email</dt><dd id="profile-email"></dd>
          </dl>
        </section>
        ${delegation?`<section class="account-section" id="connections-panel" hidden>
          <h2>API connections</h2>
          <ul id="connections" class="session-list"></ul>
          <p class="status" id="connections-status" role="status"></p>
        </section>`:''}
        <section class="account-section" aria-labelledby="sessions-heading">
          <h2 id="sessions-heading">Active sessions</h2>
          <ul class="session-list" id="sessions" aria-label="Active sessions"></ul>
          ${status("sessions-status")}
          <button type="button" class="button secondary" id="revoke-others" disabled>Sign out of other sessions</button>
        </section>
        <section class="account-section">
          <a href="/admin" id="operator-link" hidden>Open operator dashboard</a>
          <h2>Passkeys</h2>
          <p>Use your device lock to sign in. You can always use Google with this account. Google sign-in is needed at least once every 30 days.</p>
          <ul id="keys" class="session-list"></ul>
          <button class="button secondary" id="add-key" disabled>Add a passkey</button>
          <p id="fresh" hidden><a href="/login">Sign in again</a> to change security settings within five minutes.</p>
          <details id="erase" hidden>
            <summary>Delete account</summary>
            <p>This permanently removes your ${short} identity, passkeys, consents and private access. Signing in again creates a new identity. Google and connected app data and sessions remain separate. ${demo ? "The apps check for deletion when you return. Remove any saved demo passkey from your password manager too." : "If enabled, scheduled backups can retain recovery records for up to 12 months."}</p>
            <form id="erase-form">
              <label>Enter your account email <input name="email" required type="email" autocomplete="off"></label>
              <label>Type DELETE <input name="confirm" pattern="DELETE" required autocomplete="off"></label>
              <button class="button secondary">Permanently delete my account</button>
            </form>
          </details>
          <p hidden id="protected">Operators and app owners must transfer responsibility before deleting an account.</p>
          ${status("key-status")}
        </section>
        <button type="button" class="button secondary" id="sign-out" disabled>Sign out here ${arrow}</button>
        ${demo ? '<button class="button secondary" id="demo-reset" type="button">End all demo sessions and clear consent</button>' : ""}
      </div>
      <p class="status" id="status" role="status" aria-live="polite">Loading your account…</p>
      <a href="/login" id="account-login" hidden>Go to sign in</a>`,
  },
  "/privacy": {
    title: "Privacy",
    body: `${demo ? "<h1>Live demo privacy</h1>" : "<h1>Privacy</h1>"}
      <div class="prose">
        <h2>Signing in with Google</h2>
        <p>${name} receives your Google account identifier, email address, verification status, name and profile picture when available. We store these details in Cloudflare D1 to recognize your account and show you which identity is signed in. We discard Google sign-in tokens after use.</p>
        <p>We use cookies for sign-in and session management. Session records may include your IP address and browser information. You can review active sessions in <a href="/account">account settings</a>.</p>
        <h2>What connected apps receive</h2>
        <p>When you approve access, the app receives your ${short} account identifier. Depending on the permissions you approve, it may also receive your email address and verification status, name and profile picture. The same account identifier can be used across connected apps. We store permissions and access grants so you can sign in again.</p>
        ${delegation?'<p>API connections share an account identifier and the permissions you choose. You can revoke them in your account. An API that checks only the signed token can continue to accept it for up to five minutes.</p>':''}
        ${demo ? "<p>Workspace and Analytics are demonstration apps. Each keeps an encrypted session cookie for up to 30 minutes. This demo has its own database. It does not share accounts with other XAuth deployments.</p>" : "<p>For apps requiring approval, we record your account identifier and email address for administrator review. An administrator may use a verified Google account link to connect an existing app account. Each app manages its own sessions and data.</p>"}
        <h2>Security and retention</h2>
        <p>Optional passkeys store a public key and device metadata here. Your biometric data stays on your device. ${demo ? "Up to five passkeys can be registered per account. We check every 15 minutes to remove expired sessions and tokens, security events older than seven days and visitor accounts after seven days without a sign-in, app authorization or passkey enrollment. The operator and app owners are exempt. We do not make monthly archives. Cloudflare database recovery history may retain deleted data for up to 30 days.</p>" : "When scheduled cleanup is enabled, we keep security events such as sign-ins, app exchanges and access changes for 30 days, and pending access requests for 90 days. The maintenance Worker checks every 15 minutes for expired tokens and sessions. If backups are enabled, encrypted monthly copies of identity links and app access records are retained for up to 12 months.</p>"}
        <h2>Managing your information</h2>
        <p>You can delete your account in <a href="/account">account settings</a>. Operators and application owners must transfer responsibility first. Deletion clears live identity links, passkeys, grants and consents. ${demo ? "Demo apps check for deletion on the next request. You can remove the saved passkey separately in your device settings." : "Existing app sessions can continue until they expire or you sign out there."}</p>
        <p>Signing out ends a session. Your account, consent records and app data remain stored. To ask about access, correction or deletion of your ${short} account information, contact your administrator. Contact the connected app for data it holds separately.</p>
      </div>`,
  },
  "/terms": {
    title: "Terms",
    body: `<h1>Terms</h1>
      <div class="prose">
        <p>Use an account you’re authorized to access. Review a connected app’s request before granting access to your account information.</p>
        ${demo ? "<p>This temporary demonstration is for evaluating XAuth. Use only your own identity. Do not store business information or rely on continued access. The service may be paused or reset.</p>" : ""}
        <p>Connected apps may have their own terms. Questions about account access can be directed to your administrator.</p>
      </div>`,
  },
  };
}

export function renderPage(path: string, options: PageOptions = {}): string {
  const {name, short, uiHeader} = branding(options.brand);
  const pages = pageContent(options, name, short);
  const wordmark = name.startsWith(short + " ")
    ? `${short} <span class="brand-sub">${name.slice(short.length+1)}</span>` : name;
  const page = path === "/review"
    ? {title:"Demo account",body:consentPage(options.consent,name,true)}
    : path === "/consent"
    ? options.refusal
      ? { title: options.refusal.pending ? "Access pending" : "Access denied", body: refusalPage(options.refusal) }
      : { title: "App consent", body: consentPage(options.consent, name) }
    : Object.hasOwn(pages, path) ? pages[path as keyof typeof pages] : {
      title: "Page not found",
      body: `<h1>Page not found</h1><a class="button secondary" href="/">Back to ${name} ${arrow}</a>`,
    };
  const email = options.supportEmail;
  const body = path === "/privacy" && email && /^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(email)
    ? page.body.replace("contact your administrator", `contact <a href="mailto:${email}">${email}</a>`)
    : page.body;
  const xauth = short === "XAuth";
  const reading = path === "/privacy" || path === "/terms";
  const title = path === "/" ? page.title : `${page.title} · ${name}`;
  const script = ["/login", "/consent", "/account", "/review"].includes(path) && !options.refusal
    ? '<script type="module" src="/ui.js"></script>'
    : "";

  return `<!doctype html>
<html lang="en" data-ui-header="${uiHeader}" data-app-name="${name}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#f4f6fa">
  <title>${title}</title>
  <style>${styles}</style>
  ${script}
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  <header class="site-header wrap">
    <a class="brand" href="/">${xauth ? crossMark : star}<span>${options.demo ? "XAuth Live Demo" : wordmark}</span></a>
    ${path === "/account" ? "" : '<a class="account-link" href="/account">My account</a>'}
  </header>
  <main class="wrap" id="main" tabindex="-1">
    <div class="panel${reading ? " reading" : ""}">
      <div class="panel-content">${body}
        ${options.review?`<p><a class="account-link" href="${escapeHtml(options.review)}">Use a demo account</a></p>`:''}</div>
      ${reading ? "" : `<div class="panel-art" aria-hidden="true">
        <div class="orbit orbit-outer"></div>
        <div class="orbit orbit-inner"></div>
        <span class="axis axis-x"></span><span class="axis axis-y"></span>
        ${xauth ? crossArt : '<span class="signal"></span>'}<span class="point point-one"></span><span class="point point-two"></span>
      </div>`}
    </div>
    ${script ? '<noscript>Enable JavaScript to use the account controls.</noscript>' : ""}
  </main>
  <footer class="site-footer wrap">
    <nav aria-label="Footer">
      <a href="/privacy"${path === "/privacy" ? ' aria-current="page"' : ""}>Privacy</a>
      <a href="/terms"${path === "/terms" ? ' aria-current="page"' : ""}>Terms</a>
      ${options.demo ? "" : '<a href="/admin">Admin</a>'}
    </nav>
  </footer>
</body>
</html>`;
}

const styles = `
  :root {
    color-scheme: light;
    font-family: system-ui, sans-serif;
    background: #f4f6fa;
    color: #16253d;
    --muted: #4f5e73;
    --blue: #244aac;
    --border: #d9e0ea;
  }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: flex; flex-direction: column; }
  [hidden] { display: none !important; }
  .wrap { width: min(100% - 3rem, 72rem); margin-inline: auto; }
  .site-header, .site-footer { display: flex; align-items: center; justify-content: space-between; }
  .site-header { min-height: 5.5rem; border-bottom: 1px solid var(--border); }
  a { color: var(--blue); text-underline-offset: .23em; }
  a:hover { color: #102d7c; }
  :focus-visible { outline: 3px solid #416ee1; outline-offset: 4px; }
  .skip { position: absolute; inset: .5rem auto auto .5rem; transform: translateY(-200%); background: white; padding: .6rem; z-index: 1; }
  .skip:focus { transform: none; }
  .brand { display: inline-flex; align-items: center; gap: .75rem; color: inherit; font-weight: 730; text-decoration: none; }
  .brand-sub, .account-link { color: var(--muted); }
  .account-link { font-size: .9rem; font-weight: 650; }
  .star { display: inline-block; width: 1.7rem; aspect-ratio: 1; background: var(--blue); clip-path: polygon(50% 0, 62% 38%, 100% 50%, 62% 62%, 50% 100%, 38% 62%, 0 50%, 38% 38%); }
  .mark { width: 1.75rem; fill: var(--blue); }
  main { flex: auto; padding-block: clamp(2rem, 9vh, 7.5rem); }
  .panel { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); border: 1px solid var(--border); border-radius: 1.5rem; overflow: hidden; background: white; box-shadow: 0 18px 48px #142f5310; }
  .panel.reading { grid-template-columns: minmax(0, 1fr); max-width: 50rem; margin-inline: auto; }
  .reading h1 { font-size: clamp(2.15rem, 5vw, 3.25rem); letter-spacing: -.05em; }
  .reading h2 { margin-top: 1.75rem; color: #16253d; }
  .panel-content { min-width: 0; padding: clamp(2rem, 6vw, 5rem); }
  h1 { margin: 0 0 1rem; font-size: clamp(2.15rem, 5.7vw, 4.75rem); letter-spacing: -.075em; line-height: 1.02; font-weight: 720; overflow-wrap: anywhere; }
  h2 { margin: 0 0 .65rem; font-size: 1.05rem; line-height: 1.4; }
  .intro, .prose { color: var(--muted); line-height: 1.62; }
  .intro { font-size: 1.08rem; max-width: 38ch; margin: 0 0 1.75rem; }
  .note { max-width: 46ch; margin: 1.5rem 0 0; font-size: .9rem; line-height: 1.55; color: var(--muted); }
  .prose p { margin: 0 0 1rem; overflow-wrap: anywhere; }
  .actions { display: flex; align-items: center; flex-wrap: wrap; gap: .65rem; }
  .button { display: inline-flex; min-height: 2.9rem; max-width: 100%; align-items: center; justify-content: center; gap: .75rem; padding: .65rem 1rem; border: 1px solid transparent; border-radius: .65rem; text-decoration: none; font: inherit; font-size: .88rem; font-weight: 700; line-height: 1.35; cursor: pointer; }
  .primary { color: white; background: var(--blue); }
  .primary:hover:not(:disabled) { background: #193884; color: white; }
  .secondary { color: #284573; border-color: #b9c8dd; background: white; }
  .secondary:hover:not(:disabled) { background: #f1f5fc; color: #162e55; }
  [hidden] { display:none !important }
  #erase { margin-top:1.2rem; color:#882e36 }
  #erase input { display:block; font:inherit; width:100%; padding:.5rem; margin:.4rem 0 1rem }
  .button:disabled { opacity: .6; cursor: default; }
  .status { font-size: .9rem; line-height: 1.5; color: var(--muted); }
  .status:empty { margin: 0; }
  .status[data-error] { color: #a12835; }
  .details { display: grid; grid-template-columns: minmax(0, .75fr) minmax(0, 1.5fr); gap: .5rem 1rem; margin: 0 0 1.25rem; font-size: .9rem; }
  .details dt { color: var(--muted); }
  .details dd { margin: 0; overflow-wrap: anywhere; }
  .permission-list { margin: 0 0 1.3rem; padding-inline-start: 1.25rem; }
  .permission-list li { padding-block: .2rem; overflow-wrap: anywhere; }
  .account-section { border-block-start: 1px solid var(--border); padding-block: 1.25rem; }
  #review-login label { display:block; font-weight:600; margin-top:1rem; }
  #review-login input { display:block; width:100%; padding:.65rem; font:inherit; border:1px solid #8996a7; border-radius:.45rem; margin-top:.3rem; }
  #connections { overflow-wrap: anywhere; }
  .account-section .details { margin-bottom: 0; }
  .session-list { list-style: none; padding: 0; margin: 0 0 .75rem; }
  .session-list li { padding: .5rem 0; display: grid; gap: .2rem; }
  .session-list li + li { border-top: 1px solid var(--border); }
  .session-list small { color: var(--muted); }
  .panel-art { display: grid; place-items: center; position: relative; overflow: hidden; min-height: 17rem; background: radial-gradient(ellipse at 48% 50%, #29477d, #172a4d 72%); color: #a9bff1; }
  .orbit, .axis, .point, .signal { position: absolute; }
  .orbit { border: 1px solid #aec7ff55; width: 78%; max-width: 26rem; aspect-ratio: 1; border-radius: 50%; }
  .orbit-inner { width: 55%; max-width: 18.3rem; border-color: #aec7ff76; }
  .axis { background: #aec7ff35; }
  .axis-x { height: 1px; width: 90%; }
  .axis-y { height: 90%; width: 1px; }
  .signal { width: 39%; max-width: 13rem; aspect-ratio: 1; background: linear-gradient(145deg, #ecf4ff, #9ab7f4 64%, #7292d9); clip-path: polygon(50% 0, 59% 41%, 100% 50%, 59% 59%, 50% 100%, 41% 59%, 0 50%, 41% 41%); }
  .signal-mark { position: absolute; width: 27%; max-width: 9rem; fill: #dfe9ff; }
  .point { width: .45rem; height: .45rem; border-radius: 50%; background: currentColor; }
  .point-one { top: 28%; left: 69%; }
  .point-two { right: 69%; bottom: 30%; }
  .site-footer { min-height: 4.75rem; border-top: 1px solid var(--border); color: var(--muted); }
  .site-footer nav { display: flex; flex-wrap: wrap; gap: 1.4rem; }
  .site-footer a { font-size: .85rem; color: inherit; }
  .site-footer a[aria-current] { font-weight: 700; }
  noscript { display: block; margin-block-start: 1rem; }
  @media (max-width: 42rem) {
    .wrap { width: min(100% - 2rem, 72rem); }
    .site-header { min-height: 4.3rem; }
    .panel { grid-template-columns: minmax(0, 1fr); }
    .panel-art { min-height: 9rem; }
    .orbit { max-width: 11rem; }
    .orbit-inner { max-width: 7.75rem; }
    .signal { max-width: 5.25rem; }
    .signal-mark { max-width: 4rem; }
    .axis-x { width: 65%; }
  }
  @media (forced-colors: active) {
    .button { border-color: ButtonText; }
    .panel-art, .star, .mark { display: none; }
    .panel { grid-template-columns: minmax(0, 1fr); }
  }
`;
