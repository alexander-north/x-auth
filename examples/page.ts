// Shared page shell for the example apps. Everything is inline so the pages work
// under a policy that blocks scripts, images and external styles.
export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export interface Person {
  name?: string;
  email?: string;
  sub: string;
}

export interface AppPage {
  /** The app's display name. */
  app: string;
  /** Labels the header. Links to `home` when provided. */
  brand: string;
  home?: string;
  /** The second app uses another color so the two are easy to tell apart. */
  second?: boolean;
  /** Omit when the session state is not known. */
  signedIn?: boolean;
  heading?: string;
  /** Trusted HTML. Escape any outside value before passing it. */
  body: string;
  footer?: string;
}

export function identity({ name, email, sub }: Person): string {
  const label = name || email || sub;
  const detail = email && email !== label ? `<small>${escapeHtml(email)}</small>` : "";
  return `<div class="person"><b aria-hidden="true">${escapeHtml([...label][0].toUpperCase())}</b>
    <span>${escapeHtml(label)}${detail}</span></div>`;
}

export function timeLeft(expiresAt: number, now = Date.now() / 1000): string {
  const minutes = Math.max(1, Math.ceil((expiresAt - now) / 60));
  if (minutes < 90) return minutes === 1 ? "1 minute" : `${minutes} minutes`;
  return `about ${Math.round(minutes / 60)} hours`;
}

export function appPage(page: AppPage): string {
  const app = escapeHtml(page.app);
  const brand = `<svg viewBox="4 6 32 28" width="26" height="23" aria-hidden="true"><path fill="#294ef3" d="M6 8h9l19 24h-9zM24 8h10l-10 12-5-6zM6 32l10-12 5 6-5 6z"/></svg>${escapeHtml(page.brand)}`;
  const glyph = page.second
    ? '<path d="M5 20V11m7 9V4m7 16v-6" stroke-width="3.4"/>'
    : '<rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/>';
  const status = page.signedIn === undefined ? ""
    : `<span class="status${page.signedIn ? " on" : ""}">${page.signedIn ? "Signed in" : "Signed out"}</span>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${app} · ${escapeHtml(page.brand)}</title>
<style>${styles}</style>
</head>
<body>
<header>${page.home ? `<a class="brand" href="${escapeHtml(page.home)}">${brand}</a>` : `<span class="brand">${brand}</span>`}</header>
<main${page.second ? ' class="second"' : ""}>
<div class="app"><svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">${glyph}</svg><span>${app}</span>${status}</div>
<h1>${escapeHtml(page.heading ?? page.app)}</h1>
${page.body}
</main>
${page.footer ? `<footer>${page.footer}</footer>` : ""}
</body>
</html>`;
}

const styles = `
:root{color-scheme:light;--blue:#294ef3;--ink:#101629;--muted:#535f78;--edge:#dfe4ef;--app:#294ef3;--tint:#edf2ff}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--ink);font:16px/1.6 system-ui,sans-serif;background:radial-gradient(ellipse 60% 50% at 50% 0,#e6edff,transparent) no-repeat,#f8faff}
header,main,footer{width:min(38rem,100% - 2rem);margin-inline:auto}
header{padding:clamp(1.5rem,6vh,4rem) 0 1.25rem}
.brand{display:inline-flex;align-items:center;gap:.6rem;font-weight:700;letter-spacing:-.02em;color:inherit;text-decoration:none}
main{background:#fff;border:1px solid var(--edge);border-radius:18px;padding:clamp(1.4rem,5vw,2.5rem);box-shadow:0 6px 26px #273e840f}
.second{--app:#7145c8;--tint:#f2eeff}
.app{display:flex;align-items:center;gap:.7rem;font-weight:600}
.glyph{width:36px;height:36px;padding:8px;border-radius:10px;color:var(--app);background:var(--tint)}
.status{margin-left:auto;font-size:.85rem;padding:.2rem .75rem;border-radius:99px;color:#47506a;background:#eef1f8}
.status.on{color:#0b6b50;background:#ddf6ea}
h1{font-size:clamp(1.9rem,6vw,2.6rem);line-height:1.12;letter-spacing:-.045em;margin:1.5rem 0 .75rem}
h2{font-size:1rem;margin:0 0 .5rem}
p{margin:0 0 1rem;color:var(--muted)}
ol{margin:0;padding-left:1.3rem;color:var(--muted)}
li{padding:.15rem 0}
li::marker{color:var(--app);font-weight:600}
a{color:#2342d4;text-underline-offset:3px}
form{margin:0}
.actions,.links{display:flex;flex-wrap:wrap;align-items:center;gap:.75rem}
.actions{margin:1.5rem 0 0}
.links{gap:.5rem 1.4rem;margin:1.25rem 0 0;font-size:.92rem}
.button{display:inline-flex;align-items:center;min-height:44px;padding:.55rem 1.1rem;border:1px solid #d4daea;border-radius:10px;background:#fff;color:var(--ink);font:600 .95rem/1.4 system-ui,sans-serif;text-decoration:none;cursor:pointer}
.button:hover{background:#f6f8ff;border-color:#bbcaf5}
.primary{background:var(--blue);border-color:#2342e8;color:#fff}
.primary:hover{background:#1838d4;border-color:#1838d4}
:focus-visible{outline:3px solid #5578ff;outline-offset:3px}
.person{display:flex;align-items:center;gap:.9rem;margin:1.25rem 0;padding:.9rem 1rem;border-radius:12px;background:#f8faff;border:1px solid var(--edge);font-weight:600}
.person b{flex:none;display:grid;place-items:center;width:38px;height:38px;border-radius:50%;color:var(--app);background:var(--tint)}
.person span{min-width:0;overflow-wrap:anywhere;line-height:1.4}
.person small{display:block;font-size:.88rem;font-weight:400;color:var(--muted)}
.steps{margin-top:1.75rem;padding-top:1.4rem;border-top:1px solid var(--edge)}
.alert{margin:0 0 1rem;padding:.8rem 1rem;border-radius:10px;color:#7d4402;background:#fff2d7}
footer{padding:1.25rem 0 3rem;font-size:.9rem;color:var(--muted)}
footer a{margin-right:1.2rem}
`;
