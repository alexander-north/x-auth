import {readFileSync} from 'node:fs'
import {Marked} from 'marked'

const esc=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const md=new Marked({renderer:{
  code({text,lang}){
    return `<div class="code"><div><span>${esc(lang||'Terminal')}</span><button class="copy">Copy</button></div><pre><code>${esc(text)}</code></pre></div>`
  }
}})
function page(label,heading,summary,sections){
  return `<div class="wrap guide"><aside><nav aria-label="On this page"><strong>On this page</strong>
  ${sections.map(([id,h])=>`<a href="#${id}">${h}</a>`).join('')}</nav></aside>
  <article><div class="eyebrow">${label}</div><h1>${heading}</h1><p class="lead">${summary}</p>
  ${sections.map(([id,h,text])=>`<section id="${id}"><h2>${h}</h2>${text}</section>`).join('')}</article></div>`
}
export function docs(icon,repo){
  const read=name=>readFileSync('../'+name,'utf8').replaceAll('\r','')
  const readme=read('README.md')
  function extract(label){
    const text=readme.split('## '+label+'\n')[1]?.split('\n## ')[0]
    if(!text)throw Error('Missing documentation section '+label)
    return text
  }
  const issuer=extract('Host an issuer')
  const client=read('packages/client/README.md').split('\n').slice(1).join('\n')
  const local=extract('Try it locally').replace('npm ci','git clone '+repo+'.git\ncd x-auth\nnpm ci')
  return page('Documentation','Get started','Run XAuth locally, deploy an issuer, and connect your first application.',[
    ['local','Run locally',md.parse(local)+`<a class="inline" href="/#demo">Try the interactive demo ${icon('arrow')}</a>`],
    ['issuer','Deploy an issuer',md.parse(issuer.replaceAll('](OPERATIONS.md)','](#operations)').replaceAll('](examples/README.md)',']('+repo+'/tree/main/examples)').replaceAll('](INTEGRATION.md)',']('+repo+'/blob/main/INTEGRATION.md)'))],
    ['client','Connect an app',md.parse(client)],
    ['admission','Access and sessions',md.parse(extract('Access and sessions'))+
      '<p>To enroll a passkey, sign in with Google and visit <code>/account</code> within five minutes. Google remains available as a fallback and is required at least once every 30 days.</p>'],
    ['operations','Run and maintain',`<p>The operator dashboard shows accounts, active sessions, grants, recent events and maintenance alerts. The optional maintenance Worker runs every 15 minutes. It needs a separate archive database and a public encryption key to retain monthly inventories.</p>
    <p>Keep the recovery key outside the deployment and rehearse decryption. Inventories exclude credentials, passkeys, tokens, signing keys and sessions. Review later revocations before reusing any permissions.</p>
    <div class="buttons"><a class="btn outline" href="${repo}/blob/main/OPERATIONS.md">Operations guide ${icon('up')}</a><a class="btn outline" href="${repo}/blob/main/SECURITY.md">Security policy ${icon('up')}</a></div>`]
  ])
}
export function architecture(icon){
  const labels=['Browser','App server','XAuth']
  const lines=[
    [0,1,'Start sign-in'],[1,0,'Redirect + PKCE'],[0,2,'Sign in and review access'],
    [2,0,'Return a code'],[0,1,'Code + state'],[1,2,'Exchange code + verifier'],
    [2,1,'Signed ID token'],[1,0,'Local cookie']
  ]
  return page('Architecture','How XAuth works','A central identity provider signs people in. Independent applications own their sessions, data, and permissions.',[
    ['system','System map',`<p>Each app registers its own callback and client credentials. Both rely on the same issuer, even when their hostnames have no domain in common.</p>
    <figure><div class="map">
    <div class="apps"><div>${icon('grid')} App A <small>Local session</small></div><div>${icon('chart')} App B <small>Local session</small></div></div>
    <div class="wires"><span>OpenID Connect</span></div>
    <div class="hub"><img width="31" height="31" alt="" src="/favicon.svg"> XAuth <small>Cloudflare Worker</small></div>
    <div class="wires down"></div>
    <div class="apps"><div>${icon('fingerprint')} Identity <small>Google or passkey</small></div><div>${icon('lock')} D1 <small>Accounts and access</small></div></div></div>
    <figcaption>Each app keeps its own cookies. The issuer stores the central session and checks admission.</figcaption></figure>
    <p>Google establishes the initial identity. XAuth keeps the verified account link and discards upstream tokens. Enrolled users can use a passkey for subsequent logins. Service-specific API access stays with each application.</p>`],
    ['flow','Sign-in sequence',`<p>The TypeScript client uses the authorization code flow with S256 PKCE. The browser carries the short-lived code back to the app. The app server handles the token exchange.</p>
    <figure><div class="sequence">
    <div class="actors">${labels.map(l=>`<b>${l}</b>`).join('')}</div>
    ${lines.map(([a,b,line])=>`<div class="seqRow"><div class="line ${Math.min(a,b)===1?'right':''} ${Math.abs(a-b)===2?'wide':''} ${b<a?'back':''}"><span><span class="sr">${labels[a]} to ${labels[b]} </span>${line}</span></div></div>`).join('')}
    </div><figcaption>Once the app validates the response and approves the user, it creates an encrypted host-only cookie.</figcaption></figure>
    <h3>What each side checks</h3><p>The app binds the transaction to the initiating browser with state, a nonce and a PKCE verifier. The issuer checks the registered client, redirect and verifier, and rechecks app admission before issuing tokens. The client validates the ID token signature, issuer, audience, expiry and nonce.</p>`],
    ['sessions','Session boundaries',`<p>Each app identifies a user by the verified issuer and subject together. XAuth uses a public subject across its clients. Email alone cannot establish that two accounts belong to the same user.</p>
    <p>The SDK defaults to an eight-hour app session. Signing out of an app ends only that session. Central logout or grant revocation can leave existing app sessions active. For immediate revocation, verify current membership on each protected request.</p>
    <a class="btn primary" href="/#demo">Try the demo ${icon('arrow')}</a>`],
    ['simulation','Inside the demo',`<p>The demo runs two fictional apps inside a single tab. It uses Web Crypto for PKCE and a temporary signing key, and the same authenticated encryption code as the SDK for each app’s session.</p><p>It simulates the issuer, account selection, consent, and cookie storage in memory. No real Google login, passkey prompt, browser redirect, or production database is involved. Use the two example Workers to test actual cross-domain cookies.</p><a class="inline" href="/docs/#client">Connect an application ${icon('arrow')}</a>`]
  ])
}
