import type {Auth,Settings} from './auth.ts'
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

const digest=async(value:string)=>{
  const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))
  return btoa(String.fromCharCode(...new Uint8Array(hash)))
}
export const repeated=(params:URLSearchParams)=>new Set(params.keys()).size!==[...params].length

// Dedicated clients have no app_access_models row. Only the linked website admits users.
export async function delegation(env:Env,params:URLSearchParams){
  const api=registeredAPIs(env).find(a=>a.resource===params.get('resource'))
  const scope=params.get('scope')??'', client=params.get('client_id'), redirect=params.get('redirect_uri')
  if(!api || !client || !redirect || !permitted(api,scope)) return null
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
  if(!permitted(api,p.get('scope')??'')) return invalid('invalid_scope')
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

export async function decide(env:Env,connection:Connection,user:User,session:string,query:URLSearchParams,
  accept:boolean,submit:()=>Promise<Response>){
  const db=env.DB
  if(accept && (await isBlocked(db,user.id) || !await admit(db,connection.api.websiteClientId,user)))
    return invalid('access_denied')
  // Consume both approvals and refusals once. A replay cannot restore a revoked grant.
  const signature=query.get('sig')?.replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
  if(!signature) return invalid()
  const used=await db.prepare('INSERT OR IGNORE INTO delegated_decisions VALUES(?,unixepoch()+600)')
    .bind(await digest(JSON.stringify([session,signature]))).run()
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
  const saved=await db.prepare(`INSERT INTO delegated_grants(id,link_id,website,subject,session_id,scope,code_hash,expires)
    SELECT ?,?,?,?,?,?,?,unixepoch()+600 WHERE EXISTS(
      SELECT 1 FROM session WHERE id=? AND userId=? AND unixepoch(expiresAt)>unixepoch())
    AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=?)
    ON CONFLICT(link_id,subject) DO UPDATE SET id=excluded.id,website=excluded.website,
      session_id=excluded.session_id,scope=excluded.scope,code_hash=excluded.code_hash,token_hash=NULL,expires=excluded.expires`)
    .bind(crypto.randomUUID(),link,api.websiteClientId,user.id,session,scope,await digest(code),session,user.id,user.id).run()
  return saved.meta.changes ? response : invalid('invalid_grant')
}

export interface Exchange {
  form:URLSearchParams
  grant?:string
}
export async function validateExchange(env:Settings,db:D1Database,exchange:Exchange,user:User,
  session:string,client:string,resource:string,scope:string){
  const p=exchange.form
  if(repeated(p) || p.get('resource')!==resource || !p.get('code') ||
    !/^[A-Za-z0-9._~-]{43,128}$/.test(p.get('code_verifier')??'') ||
    (p.has('scope') && p.get('scope')!==scope)) return false
  const params=new URLSearchParams({client_id:client,resource,scope,redirect_uri:p.get('redirect_uri')??''})
  const link=await delegation({...env,DB:db},params)
  if(!link || !await admit(db,link.api.websiteClientId,user)) return false
  const grant=await db.prepare(`SELECT id FROM delegated_grants WHERE code_hash=? AND link_id=? AND subject=?
    AND session_id=? AND scope=? AND website=? AND expires>unixepoch()`)
    .bind(await digest(p.get('code')!),link.link,user.id,session,scope,link.api.websiteClientId).first<string>('id')
  if(!grant) return false
  exchange.grant=grant
  return true
}

// Only a token actually returned by this issuer can be active. An exact digest lookup
// avoids trusting unverified JWT claims or storing bearer credentials.
export async function finishExchange(db:D1Database,exchange:Exchange,result:Response){
  if(!result.ok || !exchange.grant) return result
  const token=await result.clone().json<{access_token:string,expires_at:number,expires_in:number}>()
  if(!token.access_token || token.expires_in!==tokenLifetime) return invalid('invalid_grant')
  const saved=await db.prepare(`UPDATE delegated_grants SET code_hash=NULL,token_hash=?,expires=?
    WHERE id=? AND code_hash IS NOT NULL AND expires>unixepoch()
    AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=delegated_grants.subject)`)
    .bind(await digest(token.access_token),token.expires_at,exchange.grant).run()
  return saved.meta.changes ? result : invalid('invalid_grant')
}

export async function active(env:Env,token:string,resource:string){
  const api=registeredAPIs(env).find(a=>a.resource===resource)
  if(!api || !token) return false
  const row=await env.DB.prepare(`SELECT g.scope,c.scopes FROM delegated_grants g
    JOIN session s ON s.id=g.session_id AND s.userId=g.subject AND unixepoch(s.expiresAt)>unixepoch()
    JOIN oauthClientResource l ON l.id=g.link_id
    JOIN oauthClient c ON c.clientId=l.clientId
    JOIN oauthResource r ON r.identifier=l.resourceId
    JOIN oauthClient w ON w.clientId=g.website
    JOIN app_access_models a ON a.client_id=g.website
    WHERE g.token_hash=? AND g.expires>unixepoch() AND g.website=? AND l.resourceId=? AND json_extract(l.metadata,'$.website')=g.website
      AND NOT coalesce(c.disabled,0) AND NOT coalesce(w.disabled,0) AND NOT coalesce(r.disabled,0)
      AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=g.subject)
      AND (a.model='public' OR EXISTS(SELECT 1 FROM app_subject_grants WHERE client_id=g.website AND subject=g.subject)
        OR (a.model='invite' AND EXISTS(SELECT 1 FROM app_email_invites
          WHERE client_id=g.website AND subject=g.subject AND revoked_at IS NULL)))`)
    .bind(await digest(token),api.websiteClientId,resource).first<{scope:string,scopes:string}>()
  return !!row && permitted(api,row.scope) && row.scope.split(' ').every(s=>JSON.parse(row.scopes).includes(s))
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
    WHERE g.subject=? AND g.expires>unixepoch() ORDER BY c.name`).bind(current.user.id)
    .all<{id:string,scope:string,expires:number,name:string,clientId:string,resource:string}>()
  const apis=registeredAPIs(env)
  return Response.json({session:current.session.id,connections:rows.results.map(row=>{
    const api=apis.find(a=>a.resource===row.resource)
    return {...row,permissions:row.scope.split(' ').map(s=>api?.permissions[s]??s)}
  })})
}
