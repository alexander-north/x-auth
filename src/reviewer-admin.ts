import {hashPassword} from 'better-auth/crypto'
import type {Settings} from './auth.ts'
import {delegation} from './delegation.ts'
import {configuredReviewer,reviewersEnabled,validGrant,type Policy} from './reviewer-policy.ts'

type Env=Settings & {DB:D1Database;INTERACTIVE?:RateLimit}

// Called only after /admin checks the operator, session age, origin and form encoding.
export async function manageReviewer(env:Env,input:FormData){
  const db=env.DB
  const field=(k:string)=>String(input.get(k)??'')
  const action=field('action')
  const invalid=()=>new Response('Check the reviewer settings or reload this page.',{status:400})
  const done=()=>Response.redirect(env.ORIGIN+'/admin#reviewers',303)
  if(!reviewersEnabled(env) || !env.INTERACTIVE || [...input.keys()].some(k=>input.getAll(k).length!==1)) return invalid()
  const password=field('reviewPassword')
  const generation=crypto.randomUUID()
  const legacy=configuredReviewer(env)
  if(action==='reviewer-disable' || action==='reviewer-rotate'){
    const disable=action==='reviewer-disable'
    if(!disable && !/^[!-~]{24,128}$/.test(password)) return invalid()
    const changed=await db.prepare(`UPDATE reviewer_accounts SET generation=?,passwordHash=?,disabled=?,inheritedGrant=NULL
      WHERE subject=? AND generation=?`).bind(generation,disable?'':await hashPassword(password),disable?1:0,
        field('target'),field('generation')).run()
    return changed.meta.changes?done():invalid()
  }

  let p:Policy, inherited:string|null=null
  if(action==='reviewer-import' && legacy){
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
    (subject,username,passwordHash,clientId,websiteClientId,resource,redirectUri,scopes,generation,inheritedGrant)
    SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10
    WHERE (?11=0 OR NOT EXISTS(SELECT 1 FROM user WHERE id=?1))
      AND NOT EXISTS(SELECT 1 FROM delegated_grants WHERE subject=?1 AND link_id=?12 AND id IS NOT ?10)`)
    .bind(p.subject,p.username,p.passwordHash,p.clientId,p.websiteClientId,p.resource,p.redirectUri,
      JSON.stringify(p.scopes),generation,inherited,action==='reviewer-create'?1:0,link.link).run()
  return saved.meta.changes?done():invalid()
}
