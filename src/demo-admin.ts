import {hashPassword} from 'better-auth/crypto'
import type {Settings} from './auth.ts'
import {delegation} from './delegation.ts'
import {legacyDemo,demoAccountsEnabled,validGrant,type Policy} from './demo-policy.ts'

type Env=Settings & {DB:D1Database;INTERACTIVE?:RateLimit}

// A date means access stops at its start in UTC. Reject rollover (e.g. February 30).
function parseExpiry(value:string){
  if(!value) return null
  const seconds=Date.parse(value+'T00:00:00Z')/1000
  if(!/^\d{4}-\d{2}-\d{2}$/.test(value) || !Number.isSafeInteger(seconds) ||
    seconds<=Date.now()/1000 || new Date(seconds*1000).toISOString().slice(0,10)!==value) return false
  return seconds
}

// Called only after /admin checks the operator, session age, origin and form encoding.
export async function manageDemoAccount(env:Env,input:FormData){
  const db=env.DB
  const field=(k:string)=>String(input.get(k)??'')
  const action=field('action')
  const invalid=()=>new Response('Check the demo account settings or reload this page.',{status:400})
  const done=()=>Response.redirect(env.ORIGIN+'/admin#demo-accounts',303)
  if(!demoAccountsEnabled(env) || !env.INTERACTIVE || [...input.keys()].some(k=>input.getAll(k).length!==1)) return invalid()
  const password=field('reviewPassword')
  const generation=crypto.randomUUID()
  const legacy=legacyDemo(env)
  const target=field('target'), previous=field('generation')
  if(action==='reviewer-grant'){
    const website=field('website')
    const resource=field('resource')
    if(!env.DELEGATED_APIS?.some(api=>api.resource===resource && api.websiteClientId===website)) return invalid()
    // Derive both sides from the stored binding. Never trust a posted website, and
    // never relax ordinary admin grants (which require a verified personal email).
    const granted=await db.prepare(`INSERT INTO app_subject_grants(client_id,subject)
      SELECT r.websiteClientId,r.subject FROM reviewer_accounts r
      JOIN app_access_models a ON a.client_id=r.websiteClientId AND a.model<>'public'
      JOIN user u ON u.id=r.subject AND u.emailVerified=0 AND u.email=r.subject||'@review.invalid'
      JOIN oauthClient c ON c.clientId=r.clientId AND NOT coalesce(c.disabled,0)
      JOIN oauthClient w ON w.clientId=r.websiteClientId AND NOT coalesce(w.disabled,0)
      JOIN oauthResource api ON api.identifier=r.resource AND NOT coalesce(api.disabled,0)
      JOIN oauthClientResource l ON l.clientId=r.clientId AND l.resourceId=r.resource
        AND json_extract(l.metadata,'$.website')=r.websiteClientId
      WHERE r.subject=? AND r.generation=? AND r.disabled=0 AND r.websiteClientId=? AND r.resource=?
        AND (r.expiresAt IS NULL OR r.expiresAt>unixepoch())
        AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=r.subject)
      ON CONFLICT DO NOTHING`).bind(target,previous,website,resource).run()
    return granted.meta.changes?done():invalid()
  }
  if(action==='reviewer-disconnect'){
    // Changing the generation invalidates pending approvals too. No password change.
    const changed=await db.prepare(`UPDATE reviewer_accounts SET generation=?,inheritedGrant=NULL
      WHERE subject=? AND generation=? AND disabled=0`).bind(generation,target,previous).run()
    return changed.meta.changes?done():invalid()
  }
  const expiresAt=parseExpiry(field('expires'))
  const label=field('label').trim()
  if(expiresAt===false || label.length>80 || /[\x00-\x1f\x7f]/.test(label)) return invalid()
  if(action==='reviewer-disable' || action==='reviewer-rotate'){
    const disable=action==='reviewer-disable'
    if(!disable && !/^[!-~]{24,128}$/.test(password)) return invalid()
    // Never clear a deadline implicitly when an older dashboard posts a rotation.
    const changed=await db.prepare(`UPDATE reviewer_accounts SET generation=?,passwordHash=?,disabled=?,inheritedGrant=NULL,
      expiresAt=CASE WHEN ? THEN ? ELSE expiresAt END
      WHERE subject=? AND generation=?`).bind(generation,disable?'':await hashPassword(password),disable?1:0,
        !disable && input.has('expires')?1:0,expiresAt,target,previous).run()
    return changed.meta.changes?done():invalid()
  }

  let p:Policy, inherited:string|null=null
  if(action==='reviewer-import' && legacy && !label && expiresAt===null){
    p=legacy
    // Only the exact, verified v1 grant may survive adoption. Do not update
    // its ID: the provider's rotation family is tied to that row.
    inherited=await db.prepare(`SELECT g.id FROM delegated_grants g JOIN oauthClientResource l ON g.link_id=l.id
      WHERE g.subject=? AND l.clientId=? AND l.resourceId=?`).bind(p.subject,p.clientId,p.resource).first<string>('id')
    if(inherited && !await validGrant(env,legacy,inherited)) inherited=null
  }else if(action==='reviewer-create'){
    const username=field('username')
    if(!/^[A-Za-z0-9._-]{3,80}$/.test(username) || !/^[!-~]{24,128}$/.test(password) ||
      username.toLowerCase()===legacy?.username.toLowerCase()) return invalid()
    const api=env.DELEGATED_APIS?.find(a=>a.resource===field('resource'))
    if(!api) return invalid()
    const scopes=field('scope').trim().split(' ')
    if(!scopes.every(s=>Object.hasOwn(api.permissions,s))) return invalid()
    if(field('offline')==='1') scopes.push('offline_access')
    const subject='reviewer_'+crypto.randomUUID().replaceAll('-','')
    if(subject===env.ADMIN_USER_ID) return invalid()
    p={subject,username,clientId:field('client'),websiteClientId:api.websiteClientId,resource:api.resource,
      redirectUri:field('redirect'),scopes,passwordHash:await hashPassword(password)}
  }else return invalid()
  const link=await delegation(env,new URLSearchParams({
    client_id:p.clientId,resource:p.resource,scope:p.scopes.join(' '),redirect_uri:p.redirectUri
  }))
  if(!link || link.api.websiteClientId!==p.websiteClientId) return invalid()
  // Compare-and-insert also covers a login racing the import. A disabled record
  // remains reserved, preventing the old secret from reactivating the account.
  const saved=await db.prepare(`INSERT OR IGNORE INTO reviewer_accounts
    (subject,username,passwordHash,clientId,websiteClientId,resource,redirectUri,scopes,generation,inheritedGrant,label,expiresAt)
    SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?13,?14
    WHERE (?11=0 OR NOT EXISTS(SELECT 1 FROM user WHERE id=?1))
      AND NOT EXISTS(SELECT 1 FROM delegated_grants WHERE subject=?1 AND link_id=?12 AND id IS NOT ?10)`)
    .bind(p.subject,p.username,p.passwordHash,p.clientId,p.websiteClientId,p.resource,p.redirectUri,
      JSON.stringify(p.scopes),generation,inherited,action==='reviewer-create'?1:0,link.link,label||null,expiresAt).run()
  return saved.meta.changes?done():invalid()
}
