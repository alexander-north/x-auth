import { build } from 'esbuild'
import { cpSync, mkdirSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { hero } from './hero.mjs'
import { docs, architecture } from './guides.mjs'
process.chdir(fileURLToPath(new URL('.',import.meta.url)))
mkdirSync('dist',{recursive:true})
cpSync('public','dist',{recursive:true})
for (const [pkg,name] of [['@fontsource-variable/inter','inter-latin-wght-normal'],['@fontsource/instrument-serif','instrument-serif-latin-400-italic']]){
  const path='../node_modules/'+pkg
  cpSync(path+'/files/'+name+'.woff2','dist/'+name+'.woff2')
  cpSync(path+'/LICENSE','dist/'+name+'-license.txt')
}
await build({absWorkingDir:process.cwd(),entryPoints:['main.js'],bundle:true,format:'esm',minify:true,outfile:'dist/site.js'})
writeFileSync('dist/network.svg',hero)
const repo='https://github.com/alexander-north/x-auth'
const icons={
  arrow:'<path d="M4 12h16m-6-6 6 6-6 6"/>',
  up:'<path d="M6 18 18 6M6 6h12v12"/>',
  play:'<path d="M7 4 20 12 7 20Z"/>',
  book:'<path d="M12 6C8 3 4 4 2 4v15q6-1 10 2 4-3 10-2V4c-2 0-6-1-10 2v15"/>',
  reset:'<path d="M3 11a9 9 0 1 1 2 7M3 4v7h7"/>',
  menu:'<path d="M3 7h18M3 17h18"/>',
  github:'<path fill="currentColor" stroke="none" d="M12 .7a11.6 11.6 0 0 0-3.67 22.61c.58.11.79-.25.79-.56v-2.16c-3.23.7-3.91-1.37-3.91-1.37-.53-1.34-1.29-1.7-1.29-1.7-1.06-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.04 1.77 2.72 1.26 3.38.96.11-.75.4-1.26.74-1.55-2.58-.29-5.29-1.29-5.29-5.74 0-1.27.45-2.31 1.2-3.12-.12-.29-.52-1.47.11-3.07 0 0 .98-.31 3.19 1.19a11.07 11.07 0 0 1 5.8 0c2.22-1.5 3.19-1.19 3.19-1.19.64 1.6.24 2.78.12 3.07a4.5 4.5 0 0 1 1.19 3.12c0 4.46-2.72 5.44-5.31 5.73.42.36.79 1.07.79 2.16v3.18c0 .31.21.68.8.56A11.6 11.6 0 0 0 12 .7Z"/>',
  fingerprint:'<path d="M4 7a10 10 0 0 1 16 0M2 13a10 10 0 0 1 .3-2M22 13a9 9 0 0 0-.4-2M5 17c1-3-1-5 2-8a7 7 0 0 1 12 5l-.4 4M8 20c2-3 0-9 4-9 5 0 1 7 4 10M12 14c0 2 0 5-1 8"/>',
  lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
  grid:'<rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/>',
  chart:'<path d="M4 21V10m8 11V3m8 18v-7" stroke-width="4"/>',
  flow:'<path d="M12 7v5m-7 4v-4h14v4"/><rect x="9" y="1" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/>',
  code:'<path d="M7 7 2 12l5 5m10-10 5 5-5 5M14 4l-4 16"/>'
}
const icon=k=>`<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icons[k]}</svg>`
const logo=`<a href="/" class="logo"><svg viewBox="4 6 32 28" width="40" height="36" aria-hidden="true"><path fill="#294ef3" d="M6 8h9l19 24h-9zM24 8h10l-10 12-5-6zM6 32l10-12 5 6-5 6z"/></svg>XAuth</a>`
const links=[['/','Overview'],['/docs/','Documentation'],['/architecture/','Architecture'],['/#demo','Demo']]
function shell(path,title,content){
  const nav=links.map(([href,label])=>`<a href="${href}" ${path===href?'aria-current="page"':''}>${label}</a>`).join('')
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} · XAuth</title>
<meta name="description" content="Self-hosted single sign-on for independent apps. Explore XAuth, try cross-domain sign-in and deploy your own OpenID Connect issuer on Cloudflare Workers and D1.">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="preload" href="/inter-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<link href="/style.css" rel="stylesheet"><link href="/guide.css" rel="stylesheet"><script type="module" src="/site.js"></script></head>
<body><a href="#main" class="skip">Skip to content</a>
<header><div class="wrap bar">${logo}<nav id="links" aria-label="Main">${nav}</nav>
<a class="github" href="${repo}">${icon('github')} GitHub ${icon('up')}</a>
<button id="menu" aria-expanded="false" aria-controls="links" aria-label="Toggle navigation">${icon('menu')}</button>
</div></header>
<main id="main">${content}</main>
<footer><div class="wrap">${logo}<a href="${repo}/blob/main/LICENSE">Apache 2.0</a>
<a href="${repo}/blob/main/SECURITY.md">Security</a><a href="${repo}/blob/main/CONTRIBUTING.md">Contributing</a>
<a href="${repo}">GitHub ${icon('up')}</a></div></footer></body></html>`
}
const visual=`<img width="620" height="486" fetchpriority="high" src="/network.svg" alt="An XAuth hub connects applications, credentials and storage.">`
const cloud=`<svg aria-hidden="true" viewBox="0 0 48 24" width="46"><path d="M1 20a6 6 0 0 1 6-7 6 6 0 0 1 8-7 12 12 0 0 1 22 6l-3 3-21 1 17 1-2 4H2Z" fill="#f48120"/><path d="m32 21 2-4 9-1-7-1 2-4c6 0 10 4 9 10Z" fill="#fcad38"/></svg>`
const google=`<svg aria-hidden="true" width="22" viewBox="0 0 24 24"><path fill="#4285f4" d="M23.5 12.3c0-.8-.1-1.6-.2-2.3H12v4.5h6.5a5.6 5.6 0 0 1-2.4 3.6v3h3.9c2.3-2.1 3.5-5.2 3.5-8.8Z"/><path fill="#34a853" d="M12 24c3.2 0 6-1 8-2.9l-3.9-3a7.2 7.2 0 0 1-10.8-3.8h-4v3.1A12 12 0 0 0 12 24"/><path fill="#fbbc05" d="M5.3 14.3a7 7 0 0 1 0-4.6V6.6h-4a12 12 0 0 0 0 10.8Z"/><path fill="#ea4335" d="M12 4.7c1.8 0 3.5.6 4.7 1.8L20.2 3A11.9 11.9 0 0 0 1.3 6.6l4 3.1a7.1 7.1 0 0 1 6.7-5Z"/></svg>`
const app=(key,name,domain,glyph)=>`<div class="app" data-app="${key}">
<div class="appIcon">${icon(glyph)}</div><div><strong>${name}</strong><small>${domain}</small></div>
<span class="status">Signed out</span><button class="btn outline" data-action="${key}">Sign in</button></div>`
const home=`<div class="intro"><section class="wrap hero">
<div class="pitch">
<a class="version" href="${repo}/blob/main/package.json"><i></i> v1.0 release candidate</a>
<h1>One sign-in.<br><em>Every app.</em></h1>
<p>Self-hosted single sign-on for apps on different domains. Built with OpenID Connect on Cloudflare Workers and D1.</p>
<div class="buttons"><a class="btn primary" href="/docs/">Get started ${icon('arrow')}</a><a class="btn outline" href="#demo">${icon('play')} Try the demo</a></div>
</div><div class="illustration">${visual}</div>
</section></div>
<div class="stack"><div class="wrap">
<span>${cloud}Cloudflare Workers</span>
<span><i class="better"></i>Better Auth</span>
<span>${google}Google sign-in</span>
<span>${icon('fingerprint')}Passkeys</span>
<span><i class="ts">TS</i>TypeScript</span></div></div>
<section class="wrap try" id="demo"><div class="eyebrow">Interactive demo</div>
<div class="live"><div><h2>Try live sign-in</h2>
<p>Use Google, add a passkey and switch between two real apps. Demo accounts expire after seven days of inactivity.</p>
<a class="policy" href="https://xauth-demo.xandernorth.com/privacy">How the demo uses your data</a></div>
<a class="btn primary" href="https://xauth-demo.xandernorth.com/">Open live demo ${icon('up')}</a></div>
<div class="heading"><h2>Try the simulation</h2><button id="reset" class="text">${icon('reset')} Reset demo</button></div>
<p>Use a fictional identity. Sign in to one app, then open the other. Try signing out of just one.</p>
<noscript>Enable JavaScript to try the interactive demo.</noscript>
<div class="lab"><div class="sessions">
<div class="issuer"><img src="/favicon.svg" alt="" width="36" height="36"><div><strong>XAuth</strong><small id="identity">No shared sign-in yet</small></div><button class="text" hidden id="end">End SSO</button></div>
${app('a','Workspace','work.example.com','grid')}
${app('b','Analytics','stats.example.org','chart')}
</div><div class="trace"><div class="traceTop"><span>Session activity</span><span class="lights">● ● ●</span></div>
<ol id="log" aria-live="polite" aria-relevant="additions"></ol></div></div>
<p class="note">${icon('lock')} This simulation uses a fictional identity and runs entirely in this tab. Refresh to clear it.</p>
<dialog aria-labelledby="request"><img src="/favicon.svg" width="44" height="44" alt=""><h3 id="request">Sign in to XAuth</h3>
<p id="explain"></p><div class="sample"><b>JD</b><span>Jamie Doe<small>jamie@example.test</small></span></div>
<div class="buttons"><button id="continue" class="btn primary">Continue</button><button id="cancel" class="btn outline">Cancel</button></div></dialog>
</section>
<section class="learn"><div class="wrap"><div class="eyebrow">Architecture</div><h2>One issuer, separate sessions</h2>
<p>Follow a sign-in from the first redirect to the encrypted cookie that stays on each app’s domain.</p>
<a href="/architecture/" class="btn outline">Explore the diagrams ${icon('arrow')}</a></div></section>`
for(const [path,title,html] of [
  ['/','Self-hosted single sign-on',home],
  ['/docs/','Documentation',docs(icon,repo)],
  ['/architecture/','Architecture',architecture(icon)],
  ['404','Page not found','<section class="wrap try"><h1>Page not found</h1><a href="/">Return to XAuth</a></section>']
]){
  const file=path==='404'?'dist/404.html':'dist'+path+'index.html'
  if(path!=='404')mkdirSync('dist'+path,{recursive:true})
  writeFileSync(file,shell(path,title,html))
}
