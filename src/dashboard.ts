import type {RegisteredAPI} from './delegation.ts'
import type {AccessModel} from './admission.ts'

type Person={id:string,email:string,name:string,emailVerified:number,blocked:number,sessions:number,keys:number,last:number|null}
type App={client_id:string,model:AccessModel,name:string,redirectUris:string,disabled:number,last:number|null}
type Link={client_id:string,email:string,subject:string|null,kind:'grant'|'invite'|'request'}
type EventRow={at:number,event:string,email:string|null,name:string|null,status:number|null,ref:string|null}
type Job={job:string,succeeded:number|null,failed:number|null,changes:number,backlog:number}
const escape=(s:string|null)=>String(s??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const time=(t:number|null)=>t?new Date(t*1000).toISOString().slice(0,16).replace('T',' ')+' UTC':'No record'
const modes=['private','invite','request','public']
const choices=(current='private')=>modes.map(m=>`<option ${m===current?'selected':''}>${m}</option>`).join('')
const field=(name:string,value:string)=>`<input type="hidden" name="${name}" value="${escape(value)}">`
const action=(label:string,op:string,id:string,target:string)=>`<form method="post">${field('client',id)}${field('target',target)}
  <button name="action" value="${op}">${label}</button></form>`

export async function dashboard(request:Request,db:D1Database,operator:string,demo=false,readOnly=false,appName='XAuth',stale=false,apis:RegisteredAPI[]=[],demoAccounts?:{legacy?:string}){
  const query=new URL(request.url).searchParams
  const offset=Math.max(0,Math.min(1000000,parseInt(query.get('offset')||'0',10)||0))
  const [people,apps,links,events,jobs,summary]=await db.batch([
    db.prepare(`SELECT id,email,name,emailVerified,
      EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=u.id) blocked,
      (SELECT count(*) FROM session WHERE userId=u.id AND unixepoch(expiresAt)>unixepoch()) sessions,
      (SELECT count(*) FROM passkey WHERE userId=u.id) keys,
      (SELECT max(at) FROM audit WHERE subject=u.id AND event='token.issued') last
      FROM user u ORDER BY email LIMIT 26 OFFSET ?`).bind(offset),
    db.prepare(`SELECT a.client_id,a.model,c.name,c.redirectUris,c.disabled,
      (SELECT max(at) FROM audit WHERE client=c.clientId AND event='token.issued') last
      FROM app_access_models a JOIN oauthClient c ON c.clientId=a.client_id ORDER BY c.name`),
    db.prepare(`SELECT g.client_id,u.email,g.subject,'grant' kind FROM app_subject_grants g JOIN user u ON g.subject=u.id
      UNION ALL SELECT client_id,email,subject,'invite' FROM app_email_invites WHERE revoked_at IS NULL
      UNION ALL SELECT r.client_id,u.email,r.subject,'request' FROM app_access_requests r JOIN user u ON r.subject=u.id ORDER BY email`),
    db.prepare(`SELECT a.at,a.event,u.email,c.name,a.status,a.ref FROM audit a
      LEFT JOIN user u ON u.id=a.subject LEFT JOIN oauthClient c ON c.clientId=a.client
      ORDER BY a.at DESC,a.id DESC LIMIT 50`),
    db.prepare('SELECT * FROM operations'),
    db.prepare(`SELECT (SELECT count(*) FROM user) users,
      count(*) FILTER (WHERE event='token.issued') issues,
      count(*) FILTER (WHERE status>=500 AND at>=unixepoch()-900) errors,
      count(*) FILTER (WHERE (status BETWEEN 400 AND 499 OR event LIKE '%.error') AND at>=unixepoch()-900) rejected,
      count(*) FILTER (WHERE status=429 AND at>=unixepoch()-900) limits
      FROM audit WHERE at>=unixepoch()-86400`)
  ])
  const users=people.results as unknown as Person[], clients=apps.results as unknown as App[]
  const access=links.results as unknown as Link[]
  const counts=summary.results[0] as Record<string,number>
  const delegates=apis.length?(await db.prepare(`SELECT c.clientId,c.name,c.scopes,c.redirectUris,l.resourceId,
    json_extract(l.metadata,'$.website') website,coalesce(r.disabled,0) retired
    FROM oauthClientResource l JOIN oauthResource r ON r.identifier=l.resourceId
    JOIN oauthClient c ON c.clientId=l.clientId WHERE NOT coalesce(c.disabled,0) ORDER BY c.name`)
    .all<{clientId:string,name:string,scopes:string,redirectUris:string,resourceId:string,website:string,retired:number}>()).results:[]
  // Keep the disable control available even for links that cannot accept new accounts.
  const demoClients=delegates.filter(c=>!c.retired &&
    apis.some(api=>api.resource===c.resourceId && api.websiteClientId===c.website) &&
    clients.some(site=>site.client_id===c.website && !site.disabled))
  const demoRows=demoAccounts && !stale?(await db.prepare(`SELECT r.subject,r.username,r.label,r.clientId,r.websiteClientId,
    r.resource,r.redirectUri,r.scopes,r.generation,r.disabled,r.expiresAt,c.name,
    EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=r.subject) blocked,
    (SELECT max(at) FROM audit WHERE subject=r.subject AND event='delegation.issued') last
    FROM reviewer_accounts r JOIN oauthClient c ON c.clientId=r.clientId ORDER BY c.name,r.username`)
    .all<{subject:string,username:string,label:string|null,clientId:string,websiteClientId:string,resource:string,redirectUri:string,
      scopes:string,generation:string,disabled:number,expiresAt:number|null,name:string,blocked:number,last:number|null}>()).results:[]
  const credentials=(expiry='')=>`<label>New password <input type="password" name="reviewPassword" autocomplete="new-password" required minlength="24" maxlength="128" pattern="[!-~]{24,128}"></label>
    <label>Stop at 00:00 UTC on <input type="date" name="expires" value="${expiry}"></label>`
  const demoPanel=demoAccounts && !stale?`<h2 id="demo-accounts">Demo accounts</h2>
    <section><p>Each login connects to one API client. Website sign-in stays disabled. Generate a unique password in your password manager (24–128 printable ASCII characters without spaces). Save it before submitting. Leave the date blank for ongoing access.</p>
    ${demoAccounts.legacy && !demoRows.some(r=>r.subject===demoAccounts.legacy)?
      '<form method="post"><button name="action" value="reviewer-import">Import the configured demo account and keep its connection</button></form>':''}
    ${demoRows.map(r=>{
      const site=clients.find(c=>c.client_id===r.websiteClientId)
      const granted=access.some(a=>a.kind==='grant' && a.client_id===r.websiteClientId && a.subject===r.subject)
      const bound=field('target',r.subject)+field('generation',r.generation)
      const expiry=r.expiresAt===null?'':new Date(r.expiresAt*1000).toISOString().slice(0,10)
      const status=r.blocked?'Blocked':r.disabled?'Disabled':r.expiresAt!==null && r.expiresAt<=Date.now()/1000?'Expired':
        !site || !demoClients.some(c=>c.clientId===r.clientId && c.resourceId===r.resource && c.website===r.websiteClientId)?'Unavailable':
        site.model!=='public' && !granted?'Needs approval':'Enabled'
      return `<details class="item"><summary>${escape(r.label||r.username)} · ${escape(r.name)} <em>${status}</em></summary>
        <p>Username <code>${escape(r.username)}</code><br>Subject <code>${escape(r.subject)}</code><br>
        Website ${escape(site?.name??r.websiteClientId)} · Client <code>${escape(r.clientId)}</code><br>API ${escape(r.resource)}<br>Callback ${escape(r.redirectUri)}<br>
        Permissions ${escape(JSON.parse(r.scopes).join(' '))}<br>Expires ${expiry?time(r.expiresAt):'never'} · Last connection in recent activity · ${time(r.last)}</p>
        ${status==='Needs approval'?`<form method="post">${bound}${field('website',r.websiteClientId)}${field('resource',r.resource)}
          <button name="action" value="reviewer-grant">Approve API access for ${escape(site!.name)}</button></form>`:''}
        ${granted?action('Withdraw explicit grant','revoke',r.websiteClientId,r.subject):''}
        <form method="post">${bound}${credentials(expiry)}
          <button name="action" value="reviewer-rotate">${r.disabled?'Set password and enable':'Rotate password and end access'}</button></form>
        ${r.disabled?'':`<form method="post">${bound}
          <button name="action" value="reviewer-disconnect">Disconnect and keep password</button>
          <button name="action" value="reviewer-disable">Disable and revoke access</button></form>`}
      </details>`
    }).join('')}
    <details class="item"><summary>Create demo account</summary>
    <p>Choose an API client. Confirm the callback and limit permissions to those needed. Grant access separately for restricted apps.</p>
    ${demoClients.map(c=>`<details class="item"><summary>${escape(c.name)} · <code>${escape(c.clientId)}</code></summary>
      <p>${escape(c.resourceId)}<br>${escape(JSON.parse(c.redirectUris)[0])}</p>
      <form method="post">${field('client',c.clientId)}${field('resource',c.resourceId)}${field('redirect',JSON.parse(c.redirectUris)[0])}
        <label>Description <input name="label" maxlength="80"></label>
        <label>Username <input name="username" autocomplete="off" required minlength="3" maxlength="80"></label>${credentials()}
        <label>API scopes <input name="scope" required value="${escape(JSON.parse(c.scopes).filter((s:string)=>s!=='offline_access').join(' '))}"></label>
        ${JSON.parse(c.scopes).includes('offline_access')?'<label><input type="checkbox" name="offline" value="1"> Allow renewal with explicit consent</label>':''}
        <button name="action" value="reviewer-create">Create demo account</button>
      </form></details>`).join('')}
    </details></section>`:''
  const alerts:string[]=[]
  if(counts.errors) alerts.push('Server errors in the last 15 minutes. Review the event history.')
  if(counts.rejected>=10) alerts.push('Elevated request failures in the last 15 minutes.')
  if(counts.limits) alerts.push('Rate limiting active in the last 15 minutes. Throttled events are sampled.')
  const jobsView=(demo?['cleanup']:['backup','cleanup']).map(name=>{
    const job=(jobs.results as unknown as Job[]).find(j=>j.job===name)
    const label=name==='backup'?'Monthly backup':'Cleanup'
    const stale=name==='backup'?new Date().toISOString().slice(0,7)!==time(job?.succeeded??null).slice(0,7):
      Date.now()/1000-(job?.succeeded??0)>2700
    if(job?.failed||stale) alerts.push(label+(job?.failed?' failed.':' is due or overdue.'))
    if(job?.backlog) alerts.push('Expired records remain in '+job.backlog+' tables. Check the next cleanup.')
    return `<span><strong>${label}</strong> · ${time(job?.succeeded??null)}${name==='cleanup'&&job?.succeeded?' · '+job.changes+' removed':''}</span>`
  }).join('')
  const rows=users.slice(0,25).map(u=>{
    const direct=clients.filter(a=>!a.disabled&&a.model!=='public'&&access.some(l=>l.client_id===a.client_id&&(
      l.kind==='grant'&&l.subject===u.id||a.model==='invite'&&l.kind==='invite'&&
      (l.subject===u.id||!l.subject&&u.emailVerified&&l.email===u.email.toLowerCase())
    )))
    const targets=clients.filter(c=>!c.disabled&&c.model!=='public'&&!direct.includes(c))
    return `<details class="item"><summary>${escape(u.email)} ${operator===u.id?'<em>Operator</em>':''}${u.blocked?'<em>Blocked</em>':''}
      <small>${u.emailVerified?'Verified':'Unverified'} · ${u.sessions} sessions · ${u.keys} passkeys · ${direct.length} restricted apps</small></summary>
      <p>${escape(u.name)} · Last app sign-in · ${time(u.last)}<br>Subject <code>${escape(u.id)}</code></p>
      ${direct.map(c=>`<div class="row">${escape(c.name)}${action('Revoke access','revoke',c.client_id,u.id)}</div>`).join('')}
      ${u.emailVerified&&targets.length?`<form method="post">${field('target',u.id)}<select name="client" aria-label="Grant access to" required><option value="">Select a restricted app</option>${targets.map(c=>`<option value="${escape(c.client_id)}">${escape(c.name)}</option>`).join('')}</select><button name="action" value="grant">Grant access</button></form>`:''}
      ${operator===u.id?'':`<div class="row">${u.sessions?action('End all issuer sessions','sessions','',u.id):''}
        ${u.keys?action('Remove passkeys','passkeys','',u.id):''}${u.blocked?action('Unblock account','unblock','',u.id):action('Block account','block','',u.id)}</div>`}</details>`
  }).join('')
  const cards=clients.map(c=>{
    const list=access.filter(l=>l.client_id===c.client_id)
    const callback:string[]=JSON.parse(c.redirectUris)
    return `<details class="item"><summary>${escape(c.name)} <em>${c.disabled?'Disabled':c.model}</em>
      <small>${list.filter(l=>l.kind==='grant').length} grants · ${list.filter(l=>l.kind==='request').length} requests · Last sign-in · ${time(c.last)}</small></summary>
      <p>Callback <code>${callback.map(escape).join('<br>')}</code><br>Client ID <code>${escape(c.client_id)}</code></p>
      ${list.map(l=>`<div class="row"><span>${escape(l.email)} · ${l.kind}${l.kind==='invite'?(l.subject?' claimed':' open')+(c.model==='invite'?'':' (inactive)'):''}</span>
        ${l.kind==='request'?action('Approve','grant',c.client_id,l.subject!)+action('Dismiss','dismiss',c.client_id,l.subject!):
          l.kind==='invite'?action('Withdraw invite','uninvite',c.client_id,l.email):action('Revoke grant','revoke',c.client_id,l.subject!)}</div>`).join('')}
      ${c.model==='invite'?`<form method="post">${field('client',c.client_id)}<input name="target" type="email" required aria-label="Invitation email" placeholder="Email address"><button name="action" value="invite">Allow by invitation</button> No email sent</form>`:''}
      <form method="post">${field('client',c.client_id)}<select name="target" aria-label="Access mode">${choices(c.model)}</select><label><input type="checkbox" required> Confirm audience change</label>
      <button name="action" value="mode">Update access</button></form></details>`
  }).join('')
  const audit=(events.results as unknown as EventRow[]).map(e=>`<tr><td>${time(e.at)}</td><td>${escape(e.event)} ${e.status??''}</td>
      <td>${escape(e.name)}</td><td>${escape(e.email)||escape(e.ref)}</td></tr>`).join('')
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
  <title>Operations · ${escape(appName)}</title><style>${style}${readOnly||stale?'form,#apps+p+section>details:last-child{display:none}':''}</style>
  <header><nav><a href="/account">✦ ${escape(appName)}</a><a href="#users">Users</a><a href="#apps">Applications</a>${demoPanel?'<a href="#demo-accounts">Demo accounts</a>':''}<a href="#activity">Activity</a></nav></header>
  <main><h1>Operations</h1>${readOnly?'<p>Live demo · Read-only. Only Workspace and Analytics can request access.</p>':stale?'<p class="warn">Viewing only. Changes are available for 15 minutes after you sign in. <a href="/login">Sign in again</a></p>':''}<section><div class="row">${[[counts.users,'Accounts'],[clients.length,'Apps'],[counts.issues,'Tokens issued · 24h'],[counts.errors,'Server errors · 15m']].map(([value,label])=>`<div class="metric">${value}<small>${label}</small></div>`).join('')}</div>
    <div class="jobs">${jobsView}</div><div class="${alerts.length?'warn':'ok'}">${alerts.join('<br>')||'No active alerts'} · <a href="/admin">Refresh</a></div></section>
  <h2 id="users">Users</h2><p>Public apps accept every signed-in user. Restricted access includes eligible invitations. App roles are managed by each application. Existing app sessions can continue after revocation or blocking. Blocking ends issuer sessions and refuses Google, passkeys and new tokens.</p>
  <section><form method="post">${field('action','lookup')}<input type="email" autocomplete="off" required name="target" aria-label="Account email" placeholder="Account email"><button>Look up user ID</button></form>
    ${rows}${offset?`<a href="?offset=${Math.max(0,offset-25)}#users">Previous users</a>`:''} ${users.length>25?`<a href="?offset=${offset+25}#users">Next users</a>`:''}</section>
  <h2 id="apps">Applications</h2><p>Private apps require grants. Invite mode also accepts verified email invitations. Request mode queues sign-ins for review. Changing modes preserves grants and invitations.</p>
  <section>${cards}<details class="item"><summary>Register an application</summary>
  <p>Use a bare HTTPS origin without a trailing slash. Store the returned secret immediately.</p>
  <form method="post"><input name="name" required placeholder="Application name"><input type="url" required name="origin" placeholder="https://app.example.com"><select name="basePath" aria-label="Callback path"><option value="/auth">/auth/callback</option><option value="/api/xauth">/api/xauth/callback</option></select><select name="model" aria-label="Access mode">${choices()}</select><button name="action" value="create">Register app</button></form></details></section>
  ${apis.length?`<h2 id="apis">API connections</h2><section>${apis.map(api=>`<details class="item"><summary>${escape(api.name)}</summary>
    <p>${escape(api.resource)}<br>Website client <code>${escape(api.websiteClientId)}</code></p>
    ${delegates.filter(c=>c.resourceId===api.resource).map(c=>`<div class="row"><span>${escape(c.name)}
      <small>Client ID <code>${escape(c.clientId)}</code> · ${escape(JSON.parse(c.scopes).join(' '))}</small></span>
      ${action('Disable client and end all connections','disable-delegate',c.clientId,api.resource)}</div>`).join('')}
    <p>Register one client for this API. Choose the permissions it can request and save any returned secret immediately.</p>
    <form method="post">${field('resource',api.resource)}
      <input name="name" placeholder="Client name" required>
      <input name="redirect" type="url" placeholder="Exact HTTPS callback" required>
      <input name="scope" aria-label="Allowed API scopes" required value="${escape(Object.keys(api.permissions).join(' '))}">
      <label><input type="checkbox" name="offline" value="1"> Allow refresh tokens with explicit offline consent</label>
      <select name="method" aria-label="Client authentication"><option>client_secret_basic</option><option>client_secret_post</option><option>none</option></select>
      <button name="action" value="delegate">Register API client</button>
    </form></details>`).join('')}</section>`:''}
  ${demoPanel}
  <h2 id="activity">Recent activity</h2><p>Latest 50 events · ${demo?7:30} days of history. Redirects and responses are separate from completed sign-ins and token issuance.</p>
  <section class="scroll"><table><thead><tr><th>Time</th><th>Event</th><th>Application</th><th>Account or reference</th></tr></thead><tbody>${audit}</tbody></table></section></main></html>`,{headers:{'Content-Type':'text/html; charset=utf-8'}})
}

const style=`*{box-sizing:border-box}body{margin:0;background:#f4f7fb;color:#182e4a;font:15px/1.55 system-ui}
header{background:#142d51}nav,main{max-width:66rem;margin:auto;padding:1.3rem}nav,.row,form,.jobs{display:flex;flex-wrap:wrap;align-items:center;gap:.8rem}
nav a{color:white;text-decoration:none;font-weight:600}nav a:first-child{margin-right:auto}h1,h2{letter-spacing:-.04em;margin-bottom:.6rem}h1{font-size:2.3rem;margin-top:.4rem}h2{margin-top:2rem}
section{background:white;border:1px solid #dce5f1;border-radius:1rem;padding:1.1rem 1.4rem}p,small,.jobs{color:#536983}small{display:block;font-size:.85rem;font-weight:400}
.metric{flex:1 1 9rem;font-size:1.9rem;font-weight:650}.jobs{margin:1rem 0}.warn,.ok{padding:.8rem;border-radius:.5rem;background:#e6f7ef;color:#12654c}.warn{background:#fff2d7;color:#7d4402}
a{color:inherit}summary,button{cursor:pointer}summary{font-weight:650;font-size:1.02rem;overflow-wrap:anywhere}.item{padding:.9rem 0}.item+.item,tr{border-top:1px solid #e3eaf2}
em{font-style:normal;background:#eaf1fe;color:#224a92;font-size:.8rem;padding:.2rem .5rem;border-radius:.4rem}.row span{margin-right:auto}
input,select,button{font:inherit;max-width:100%;padding:.48rem .7rem;border:1px solid #c6d2e0;border-radius:.5rem;background:white;color:inherit}
form{margin:.45rem 0}button{background:#224f99;color:white;border-color:transparent}button:hover{background:#142d51}code,p,span{overflow-wrap:anywhere}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:.6rem;font-size:.87rem}`
