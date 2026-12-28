import {hashPassword} from 'better-auth/crypto'
import type {Settings} from './auth.ts'
import {delegation} from './delegation.ts'
import {demoAccountsEnabled} from './demo-policy.ts'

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

  if(action!=='reviewer-create') return invalid()
  const username=field('username')
  if(!/^[A-Za-z0-9._-]{3,80}$/.test(username) || !/^[!-~]{24,128}$/.test(password)) return invalid()
  const client=field('client'), resource=field('resource'), redirect=field('redirect')
  const scopes=field('scope').trim().split(' ')
  // Renewal is opt-in through the separate checkbox only.
  if(scopes.includes('offline_access')) return invalid()
  if(field('offline')==='1') scopes.push('offline_access')
  const link=await delegation(env,new URLSearchParams({
    client_id:client,resource,scope:scopes.join(' '),redirect_uri:redirect
  }))
  if(!link) return invalid()
  const subject='reviewer_'+crypto.randomUUID().replaceAll('-','')
  if(subject===env.ADMIN_USER_ID) return invalid()
  const saved=await db.prepare(`INSERT OR IGNORE INTO reviewer_accounts
    (subject,username,passwordHash,clientId,websiteClientId,resource,redirectUri,scopes,generation,label,expiresAt)
    SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11
    WHERE NOT EXISTS(SELECT 1 FROM user WHERE id=?1)`)
    .bind(subject,username,await hashPassword(password),client,link.api.websiteClientId,resource,redirect,
      JSON.stringify(scopes),generation,label||null,expiresAt).run()
  return saved.meta.changes?done():invalid()
}
