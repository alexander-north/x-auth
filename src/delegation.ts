import type {Auth,Settings} from './auth.ts'
import {configuredReviewer,isReviewer,newGrantId,reviewerGrant,reviewerFor,type Reviewer} from './reviewer-policy.ts'
import {admit} from './admission.ts'
import {isBlocked} from './accounts.ts'
import {branding} from './branding.ts'

export interface RegisteredAPI {
  resource:string
  name:string
  websiteClientId:string
  permissions:Record<string,string>
}
type Env=Settings & {DB:D1Database}
type User={id:string,email:string,emailVerified:boolean}
export const tokenLifetime=300
export const idleLifetime=30*86400
const maxLifetime=90*86400
export const offlinePermission='Keep access after sign-out and renew it automatically for up to 90 days'
const reserved=new Set(['openid','email','profile','address','phone','offline_access'])
export const invalid=(error='invalid_request')=>Response.json({error},{status:400})

export function exactHttps(value:string){
  if(!URL.canParse(value) || /[*#\\\s]/.test(value)) return false
  const url=new URL(value)
  return url.protocol==='https:' && !url.username && !url.password && (url.href===value || url.origin===value)
}

// Private Worker configuration is the allowlist. Old database rows cannot enable a resource.
export function registeredAPIs(env:Settings){
  if(env.DEMO_MODE || !env.DELEGATED_APIS) return []
  const apis=env.DELEGATED_APIS
  if(!Array.isArray(apis) || new Set(apis.map(a=>a.resource)).size!==apis.length ||
    apis.some(a=>!exactHttps(a.resource) || a.resource.includes('?') || new URL(a.resource).origin===env.ORIGIN ||
      !a.websiteClientId || !a.name?.trim() || !Object.keys(a.permissions).length ||
      Object.entries(a.permissions).some(([s,d])=>reserved.has(s) || !/^[a-zA-Z][\w.:-]{0,99}$/.test(s) || !d.trim())))
    throw Error('Invalid API configuration')
  return apis
}

export function permitted(api:RegisteredAPI,scope:string){
  const scopes=scope.split(' ')
  return new Set(scopes).size===scopes.length && scopes.every(s=>Object.hasOwn(api.permissions,s))
}

function validScope(api:RegisteredAPI,scope:string){
  const requested=scope.split(' ')
  const apiScopes=requested.filter(s=>s!=='offline_access')
  return requested.length-apiScopes.length<=1 && permitted(api,apiScopes.join(' '))
}

const digest=async(value:string)=>{
  const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))
  return btoa(String.fromCharCode(...new Uint8Array(hash)))
}
// Better Auth 1.7.30 uses unpadded base64url SHA-256 for stored OAuth
// credentials, including authorizationCodeId shared by a rotation family.
const providerHash=async(value:string)=>(await digest(value)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
export const repeated=(params:URLSearchParams)=>new Set(params.keys()).size!==[...params].length

// Dedicated clients have no app_access_models row. Only the linked website admits users.
export async function delegation(env:Env,params:URLSearchParams){
  const api=registeredAPIs(env).find(a=>a.resource===params.get('resource'))
  const scope=params.get('scope')??'', client=params.get('client_id'), redirect=params.get('redirect_uri')
  if(!api || !client || !redirect || !validScope(api,scope)) return null
  const link=await env.DB.prepare(`SELECT l.id,c.name,c.redirectUris,c.scopes FROM oauthClientResource l
    JOIN oauthClient c ON c.clientId=l.clientId
    JOIN oauthClient w ON w.clientId=? AND COALESCE(w.subjectType,'public')='public'
    JOIN oauthResource r ON r.identifier=l.resourceId
    WHERE l.clientId=? AND l.resourceId=? AND json_extract(l.metadata,'$.website')=w.clientId
      AND NOT coalesce(c.disabled,0) AND NOT coalesce(w.disabled,0) AND NOT coalesce(r.disabled,0)
      AND c.requirePKCE=1 AND NOT coalesce(c.skipConsent,0)
      AND r.signingAlgorithm='RS256' AND r.accessTokenTtl=?
      AND NOT EXISTS(SELECT 1 FROM app_access_models WHERE client_id=c.clientId)`)
    .bind(api.websiteClientId,client,api.resource,tokenLifetime)
    .first<{id:string,name:string,redirectUris:string,scopes:string}>()
  if(!link || !JSON.parse(link.redirectUris).includes(redirect) ||
    !scope.split(' ').every(s=>JSON.parse(link.scopes).includes(s))) return null
  return {api,client,scope,link:link.id,name:link.name,redirect}
}
type Connection=NonNullable<Awaited<ReturnType<typeof delegation>>>

export async function authorizeAPI(request:Request,env:Env,auth:Auth){
  const url=new URL(request.url), p=url.searchParams
  if(request.method!=='GET' || repeated(p) || p.get('response_type')!=='code' ||
    p.get('code_challenge_method')!=='S256' || !/^[\w-]{43}$/.test(p.get('code_challenge')??'') ||
    p.has('claims') || p.has('request') || p.has('request_uri')) return invalid()
  const api=registeredAPIs(env).find(a=>a.resource===p.get('resource'))
  if(!api) return invalid('invalid_target')
  if(!validScope(api,p.get('scope')??'')) return invalid('invalid_scope')
  if(!await delegation(env,p)) return invalid('invalid_target')
  // An old provider consent alone may never issue a new delegated code.
  const prompt=new Set((p.get('prompt')??'').split(' ').filter(Boolean))
  if(prompt.has('none')) return invalid('consent_required')
  prompt.add('consent')
  p.set('prompt',[...prompt].join(' '))
  return auth.handler(new Request(url,{headers:request.headers}))
}

// The consent proof covers the exact policy shown, even across a configuration change.
export function consentContext(query:string,connection:Connection){
  const {api,link,name}=connection
  return JSON.stringify(['delegation',query,link,name,api])
}

export function destination(link:Connection){
  return {client:link.client,website:link.api.websiteClientId,resource:link.api.resource,redirect:link.redirect,scope:link.scope}
}

async function admitted(env:Env,link:Connection,user:User){
  if(!isReviewer(user.id)) return admit(env.DB,link.api.websiteClientId,user)
  if(!await reviewerFor(env,env.DB,user.id,destination(link))) return false
  // No invitation claiming or access requests for a synthetic subject.
  return !!await env.DB.prepare(`SELECT 1 FROM app_access_models a WHERE a.client_id=? AND
    (a.model='public' OR EXISTS(SELECT 1 FROM app_subject_grants WHERE client_id=a.client_id AND subject=?))`)
    .bind(link.api.websiteClientId,user.id).first()
}

export async function decide(env:Env,connection:Connection,user:User,session:string,query:URLSearchParams,
  accept:boolean,submit:()=>Promise<Response>,reviewer?:Reviewer){
  const db=env.DB
  if(accept && isReviewer(user.id) && reviewer?.subject!==user.id) return invalid('access_denied')
  if(accept && (await isBlocked(db,user.id) || !await admitted(env,connection,user)))
    return invalid('access_denied')
  // Consume both approvals and refusals once. A replay cannot restore a revoked grant.
  const signature=query.get('sig')?.replace(/[ +]/g,'-').replaceAll('/','_').replace(/=+$/,'')
  if(!signature) return invalid()
  // One decision for every reviewer sharing this request, including a
  // refusal made before typing a username. Honor still-live v1 decisions.
  const sample=isReviewer(user.id)
  const decisionKey=sample?'reviewer:'+connection.client:session
  const legacy=sample?configuredReviewer(env):null
  const key=(id:string)=>digest(JSON.stringify([id,signature]))
  const used=await db.prepare(`INSERT OR IGNORE INTO delegated_decisions
    SELECT ?,unixepoch()+600 WHERE NOT EXISTS(SELECT 1 FROM delegated_decisions WHERE proof_hash=?)`)
    .bind(await key(decisionKey),legacy?await key(legacy.subject):null).run()
  if(!used.meta.changes) return invalid()
  const response=await submit()
  if(!response.ok) return response
  if(!accept){
    await db.prepare("INSERT INTO audit(event,client,subject) SELECT 'delegation.declined',?,id FROM user WHERE id=?")
      .bind(connection.client,user.id).run()
    return response
  }
  const {url}=await response.clone().json<{url:string}>()
  const destination=new URL(url,env.ORIGIN), code=destination.searchParams.get('code')
  if(!code || destination.origin+destination.pathname!==new URL(connection.redirect).href ||
    destination.searchParams.get('iss')!==env.ORIGIN+'/api/auth') return invalid('invalid_grant')
  const {link,scope,api}=connection
  const family=scope.split(' ').includes('offline_access')?await providerHash(code):null
  // Refuse stale approvals if rotation or withdrawal won the race with the provider.
  const generationGuard=reviewer?`AND coalesce((SELECT CASE WHEN disabled THEN 'disabled' ELSE generation END
    FROM reviewer_accounts WHERE subject=?), '')=?`:''
  const saved=await db.prepare(`INSERT INTO delegated_grants(id,link_id,website,subject,session_id,scope,code_hash,expires,family,max_expires)
    SELECT ?,?,?,?,?,?,?,unixepoch()+600,?,unixepoch()+? WHERE EXISTS(
      SELECT 1 FROM session WHERE id=? AND userId=? AND unixepoch(expiresAt)>unixepoch())
    AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=?) ${generationGuard}
    ON CONFLICT(link_id,subject) DO UPDATE SET id=excluded.id,website=excluded.website,
      session_id=excluded.session_id,scope=excluded.scope,code_hash=excluded.code_hash,token_hash=NULL,expires=excluded.expires,
      family=excluded.family,max_expires=excluded.max_expires,refresh_hash=NULL,refreshing=0,access_expires=NULL`)
    .bind(await newGrantId(env,reviewer),link,api.websiteClientId,user.id,session,scope,await digest(code),family,maxLifetime,session,user.id,user.id,
      ...(reviewer?[user.id,reviewer.generation]:[])).run()
  return saved.meta.changes ? response : invalid('invalid_grant')
}

export interface Exchange {
  form:URLSearchParams
  grant?:string
  previous?:string
  offline?:boolean
}
export async function validateExchange(env:Settings,db:D1Database,exchange:Exchange,user:User,
  session:string,client:string,resource:string,scope:string){
  const p=exchange.form
  if(repeated(p) || p.get('resource')!==resource || !p.get('code') ||
    !/^[A-Za-z0-9._~-]{43,128}$/.test(p.get('code_verifier')??'') ||
    (p.has('scope') && p.get('scope')!==scope)) return false
  const params=new URLSearchParams({client_id:client,resource,scope,redirect_uri:p.get('redirect_uri')??''})
  const link=await delegation({...env,DB:db},params)
  if(!link || !await admitted({...env,DB:db},link,user)) return false
  const grant=await db.prepare(`SELECT id FROM delegated_grants WHERE code_hash=? AND link_id=? AND subject=?
    AND session_id=? AND scope=? AND website=? AND expires>unixepoch()`)
    .bind(await digest(p.get('code')!),link.link,user.id,session,scope,link.api.websiteClientId).first<string>('id')
  if(!grant || !await reviewerGrant(env,db,user.id,grant,destination(link))) return false
  exchange.grant=grant
  exchange.offline=scope.split(' ').includes('offline_access')
  return true
}

// Refresh and online status use existing admission only. Neither can claim a
// fresh invitation, create an access request or restore a withdrawn grant.
const allowed=`NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=g.subject)
  AND (a.model='public' OR EXISTS(SELECT 1 FROM app_subject_grants WHERE client_id=g.website AND subject=g.subject)
    OR (a.model='invite' AND EXISTS(SELECT 1 FROM app_email_invites
      WHERE client_id=g.website AND subject=g.subject AND revoked_at IS NULL)))`

export async function validateRefresh(env:Settings,db:D1Database,exchange:Exchange,user:User,scopes:readonly string[]){
  const p=exchange.form, token=p.get('refresh_token')
  if(!token || repeated(p) || p.get('grant_type')!=='refresh_token' || !scopes.includes('offline_access')) return false
  const hash=await providerHash(token)
  const grant=await db.prepare(`SELECT g.id,g.scope,g.website,l.clientId,l.resourceId,c.redirectUris
    FROM oauthRefreshToken t JOIN delegated_grants g ON g.family=t.authorizationCodeId AND g.subject=t.userId
    JOIN oauthClientResource l ON l.id=g.link_id AND l.clientId=t.clientId
    JOIN oauthClient c ON c.clientId=l.clientId
    JOIN app_access_models a ON a.client_id=g.website
    WHERE t.token=? AND g.subject=? AND g.expires>unixepoch() AND g.max_expires>=unixepoch()+?
      AND json_array_length(t.resources)=1 AND json_extract(t.resources,'$[0]')=l.resourceId
      AND ${allowed}`).bind(hash,user.id,tokenLifetime)
    .first<{id:string,scope:string,website:string,clientId:string,resourceId:string,redirectUris:string}>()
  if(!grant || (p.has('resource') && p.get('resource')!==grant.resourceId) ||
    [...scopes].sort().join(' ')!==grant.scope.split(' ').sort().join(' ')) return false
  const link=await delegation({...env,DB:db},new URLSearchParams({client_id:grant.clientId,resource:grant.resourceId,
    scope:grant.scope,redirect_uri:JSON.parse(grant.redirectUris)[0]}))
  if(!link || link.api.websiteClientId!==grant.website ||
    !await reviewerGrant(env,db,user.id,grant.id,destination(link))) return false

  // Serialize even requests that both passed the provider's initial lookup.
  // A second use of the same authenticated credential ends just this family.
  const reserved=await db.prepare(`UPDATE delegated_grants SET refreshing=1
    WHERE id=? AND refresh_hash=? AND refreshing=0 AND expires>unixepoch()`).bind(grant.id,hash).run()
  if(!reserved.meta.changes){
    await db.prepare('DELETE FROM delegated_grants WHERE id=?').bind(grant.id).run()
    return false
  }
  exchange.grant=grant.id
  exchange.previous=hash
  exchange.offline=true
  return true
}

// Only a token actually returned by this issuer can be active. An exact digest lookup
// avoids trusting unverified JWT claims or storing bearer credentials.
export async function finishExchange(db:D1Database,exchange:Exchange,result:Response){
  if(!exchange.grant) return result
  const fail=async()=>{
    if(exchange.offline) await db.prepare('DELETE FROM delegated_grants WHERE id=?').bind(exchange.grant!).run()
    return invalid('invalid_grant')
  }
  if(!result.ok) return fail()
  const token=await result.clone().json<{access_token:string,expires_at:number,expires_in:number,refresh_token?:string}>()
  if(!token.access_token || token.expires_in!==tokenLifetime || !!token.refresh_token!==exchange.offline) return fail()
  const refresh=token.refresh_token?await providerHash(token.refresh_token):null
  // Commit both credentials together only if the grant and the provider's
  // replacement row still exist. Revocation during signing must win.
  const saved=await db.prepare(`UPDATE delegated_grants SET code_hash=NULL,token_hash=?1,access_expires=?2,
    refresh_hash=?3,refreshing=0,session_id=CASE WHEN ?3 IS NULL THEN session_id ELSE NULL END,
    expires=CASE WHEN ?3 IS NULL THEN ?2 ELSE min(max_expires,?4) END
    WHERE id=?5 AND expires>unixepoch() AND max_expires>=?2
    AND ((?6 IS NULL AND code_hash IS NOT NULL) OR (refresh_hash=?6 AND refreshing=1))
    AND (?3 IS NULL OR EXISTS(SELECT 1 FROM oauthRefreshToken t WHERE t.token=?3
      AND t.authorizationCodeId=delegated_grants.family AND t.revoked IS NULL))
    AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=delegated_grants.subject)`)
    .bind(await digest(token.access_token),token.expires_at,refresh,token.expires_at-tokenLifetime+idleLifetime,
      exchange.grant,exchange.previous??null).run()
  return saved.meta.changes ? result : fail()
}

// Only authenticated introspection can ask about a refresh credential.
export async function active(env:Env,token:string,resource:string,refresh=false){
  const api=registeredAPIs(env).find(a=>a.resource===resource)
  if(!api || !token) return false
  const row=await env.DB.prepare(`SELECT g.id,g.subject,g.scope,c.scopes,c.redirectUris,l.clientId FROM delegated_grants g
    LEFT JOIN session s ON s.id=g.session_id AND s.userId=g.subject AND unixepoch(s.expiresAt)>unixepoch()
    JOIN oauthClientResource l ON l.id=g.link_id
    JOIN oauthClient c ON c.clientId=l.clientId
    JOIN oauthResource r ON r.identifier=l.resourceId
    JOIN oauthClient w ON w.clientId=g.website
    JOIN app_access_models a ON a.client_id=g.website
    WHERE ${refresh?'g.refresh_hash=? AND g.refreshing=0':'g.token_hash=? AND g.access_expires>unixepoch()'}
      AND g.expires>unixepoch() AND g.max_expires>unixepoch()
      AND (g.refresh_hash IS NOT NULL OR s.id IS NOT NULL) AND g.website=? AND l.resourceId=? AND json_extract(l.metadata,'$.website')=g.website
      AND NOT coalesce(c.disabled,0) AND NOT coalesce(w.disabled,0) AND NOT coalesce(r.disabled,0)
      AND ${allowed}`)
    .bind(await (refresh?providerHash(token):digest(token)),api.websiteClientId,resource).first<{
      id:string,subject:string,scope:string,scopes:string,redirectUris:string,clientId:string
    }>()
  if(!row || !validScope(api,row.scope) || !row.scope.split(' ').every(s=>JSON.parse(row.scopes).includes(s))) return false
  if(!isReviewer(row.subject)) return 'user'
  return await reviewerGrant(env,env.DB,row.subject,row.id,{client:row.clientId,resource,website:api.websiteClientId,
    redirect:JSON.parse(row.redirectUris)[0],scope:row.scope})?'reviewer':false
}

export async function connections(request:Request,env:Env,auth:Auth){
  const deny=()=>new Response(null,{status:403})
  if(request.headers.get(branding(env).uiHeader)!=='1') return deny()
  const current=await auth.api.getSession({headers:request.headers})
  if(!current) return deny()
  if(request.method==='POST'){
    if(request.headers.get('origin')!==env.ORIGIN) return deny()
    const data=await request.json<{id:string,session:string}>().catch(()=>null)
    if(typeof data?.id!=='string' || data.session!==current.session.id) return deny()
    const removed=await env.DB.prepare('DELETE FROM delegated_grants WHERE id=? AND subject=?')
      .bind(data.id,current.user.id).run()
    return removed.meta.changes?new Response(null,{status:204}):deny()
  }
  const rows=await env.DB.prepare(`SELECT g.id,g.scope,g.expires,c.name,c.clientId,l.resourceId AS resource
    FROM delegated_grants g JOIN oauthClientResource l ON g.link_id=l.id JOIN oauthClient c ON c.clientId=l.clientId
    WHERE g.subject=? AND g.expires>unixepoch() AND g.max_expires>unixepoch() ORDER BY c.name`).bind(current.user.id)
    .all<{id:string,scope:string,expires:number,name:string,clientId:string,resource:string}>()
  const apis=registeredAPIs(env)
  return Response.json({session:current.session.id,connections:rows.results.map(row=>{
    const api=apis.find(a=>a.resource===row.resource)
    return {...row,permissions:row.scope.split(' ').map(s=>s==='offline_access'?offlinePermission:api?.permissions[s]??s)}
  })})
}
