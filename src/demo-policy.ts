import {constantTimeEqual,makeSignature} from 'better-auth/crypto'
import type {Settings} from './auth.ts'

// Keep the deployed namespace and status contract. Even malformed reserved subjects
// are excluded from personal sign-in, independently of the feature switch.
export const isDemoSubject=(id:string)=>id.startsWith('reviewer_')
export type Policy={
  subject:string
  username:string
  passwordHash:string
  clientId:string
  websiteClientId:string
  resource:string
  redirectUri:string
  scopes:string[]
}
export type DemoAccount=Policy & {generation:string;inheritedGrant:string|null}
type Row=Omit<DemoAccount,'scopes'> & {scopes:string;disabled:number;expiresAt:number|null}
type Destination={client:string;resource:string;website:string;redirect:string;scope:string}

function valid(env:Settings,p:Policy){
  return !env.DEMO_MODE && [p.subject,p.username,p.passwordHash,p.resource,p.websiteClientId,p.clientId,p.redirectUri]
    .every(v=>typeof v==='string' && v.length) &&
    /^reviewer_[a-f0-9]{32}$/.test(p.subject) && p.subject!==env.ADMIN_USER_ID &&
    /^[a-zA-Z0-9._-]{3,80}$/.test(p.username) && /^[a-f0-9]{32}:[a-f0-9]{128}$/.test(p.passwordHash) &&
    Array.isArray(p.scopes) && p.scopes.length>0 && p.scopes.every(s=>typeof s==='string') &&
    env.DELEGATED_APIS?.some(api=>api.resource===p.resource && api.websiteClientId===p.websiteClientId &&
      p.scopes.every(s=>s==='offline_access' || Object.hasOwn(api.permissions,s)))
}

// Existing deployments can upgrade without rewriting the old secret or expiring grants.
// After import a managed row, including a disabled row, always wins for its subject.
export function legacyDemo(env:Settings):DemoAccount|null{
  if(!env.REVIEWER_ACCESS || env.REVIEWER_ACCESS==='managed') return null
  try{
    const p=JSON.parse(env.REVIEWER_ACCESS) as Policy
    return valid(env,p)?{...p,generation:'',inheritedGrant:null}:null
  }catch{return null}
}
export function demoAccountsEnabled(env:Settings){
  return !env.DEMO_MODE && (env.REVIEWER_ACCESS==='managed' || !!legacyDemo(env))
}

export function matches(p:Policy,target:Destination){
  return target.client===p.clientId && target.website===p.websiteClientId &&
    target.resource===p.resource && target.redirect===p.redirectUri &&
    target.scope.split(' ').every(s=>p.scopes.includes(s))
}

function managed(env:Settings,row:Row):DemoAccount|null{
  if(row.disabled!==0 || !row.generation) return null
  if(row.expiresAt!==null && (!Number.isSafeInteger(row.expiresAt) || row.expiresAt<=Date.now()/1000)) return null
  const p={...row,scopes:JSON.parse(row.scopes)}
  return valid(env,p)?p:null
}
// Demo identities cannot use invitations or file access requests. The website's
// public policy or an explicit grant gates only this delegated connection.
export async function admitDemo(env:Settings,db:D1Database,subject:string,target:Destination){
  if(!await demoFor(env,db,subject,target)) return false
  return !!await db.prepare(`SELECT 1 FROM app_access_models a WHERE a.client_id=? AND
    (a.model='public' OR EXISTS(SELECT 1 FROM app_subject_grants WHERE client_id=a.client_id AND subject=?))`)
    .bind(target.website,subject).first()
}

export async function demoFor(env:Settings,db:D1Database,subject:string,target:Destination){
  if(!demoAccountsEnabled(env)) return null
  const row=await db.prepare('SELECT * FROM reviewer_accounts WHERE subject=?').bind(subject).first<Row>()
  const p=row?managed(env,row):legacyDemo(env)
  return p?.subject===subject && matches(p,target)?p:null
}

export async function candidates(env:Settings,db:D1Database,target:Destination){
  if(!demoAccountsEnabled(env)) return []
  const legacy=legacyDemo(env)
  const rows=await db.prepare(`SELECT r.* FROM reviewer_accounts r
    JOIN user u ON u.id=r.subject AND u.email=r.subject||'@review.invalid' AND u.emailVerified=0
    JOIN app_access_models a ON a.client_id=r.websiteClientId
    WHERE r.clientId=? AND r.resource=? AND r.disabled=0
      AND (a.model='public' OR EXISTS(SELECT 1 FROM app_subject_grants WHERE client_id=a.client_id AND subject=r.subject))
      AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=r.subject)
    ORDER BY r.subject`).bind(target.client,target.resource).all<Row>()
  const list=rows.results.map(r=>managed(env,r)).filter((p):p is DemoAccount=>!!p && matches(p,target))
  if(legacy && matches(legacy,target) && !await db.prepare(`SELECT 1 FROM reviewer_accounts
    WHERE subject=?1 OR username=?2 UNION ALL SELECT 1 FROM blocked_accounts WHERE subject=?1`)
    .bind(legacy.subject,legacy.username).first()) list.push(legacy)
  return list
}

// Only the account's own generation matters. The v1 input is byte-for-byte
// compatible while the original account is still configured by the operator.
async function tag(env:Settings,id:string,p:DemoAccount){
  return makeSignature(JSON.stringify(p.generation?
    ['x-auth/reviewer/v2',id,p.subject,p.generation]:
    ['x-auth/reviewer/v1',id,env.REVIEWER_ACCESS]),env.BETTER_AUTH_SECRET)
}
export async function newGrantId(env:Settings,p?:DemoAccount){
  const id=crypto.randomUUID()
  return p?id+'.'+await tag(env,id,p):id
}

export async function validGrant(env:Settings,p:DemoAccount,grant:string){
  if(p.inheritedGrant && constantTimeEqual(grant,p.inheritedGrant)) return true
  const [id,proof,...rest]=grant.split('.')
  return !!proof && !rest.length && constantTimeEqual(proof,await tag(env,id,p))
}
export async function validDemoGrant(env:Settings,db:D1Database,subject:string,grant:string,target:Destination){
  if(!isDemoSubject(subject)) return true
  const p=await demoFor(env,db,subject,target)
  return !!p && validGrant(env,p,grant)
}
