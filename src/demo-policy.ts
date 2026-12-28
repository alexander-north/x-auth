import {constantTimeEqual,makeSignature} from 'better-auth/crypto'
import type {Settings} from './auth.ts'

// Keep the deployed namespace and status contract. Even malformed reserved subjects
// are excluded from personal sign-in, independently of the feature switch.
export const isDemoSubject=(id:string)=>id.startsWith('reviewer_')
export type DemoAccount={
  subject:string
  username:string
  passwordHash:string
  clientId:string
  websiteClientId:string
  resource:string
  redirectUri:string
  scopes:string[]
  generation:string
  inheritedGrant:string|null
}
type Row=Omit<DemoAccount,'scopes'> & {scopes:string;disabled:number;expiresAt:number|null}
type Destination={client:string;resource:string;website:string;redirect:string;scope:string}

function valid(env:Settings,p:DemoAccount){
  return !env.DEMO_MODE && [p.subject,p.username,p.passwordHash,p.resource,p.websiteClientId,p.clientId,p.redirectUri]
    .every(v=>typeof v==='string' && v.length) &&
    /^reviewer_[a-f0-9]{32}$/.test(p.subject) && p.subject!==env.ADMIN_USER_ID &&
    /^[a-zA-Z0-9._-]{3,80}$/.test(p.username) && /^[a-f0-9]{32}:[a-f0-9]{128}$/.test(p.passwordHash) &&
    Array.isArray(p.scopes) && p.scopes.length>0 && p.scopes.every(s=>typeof s==='string') &&
    env.DELEGATED_APIS?.some(api=>api.resource===p.resource && api.websiteClientId===p.websiteClientId &&
      p.scopes.every(s=>s==='offline_access' || Object.hasOwn(api.permissions,s)))
}

export function demoAccountsEnabled(env:Settings){
  return !env.DEMO_MODE && env.REVIEWER_ACCESS==='managed'
}

function matches(p:DemoAccount,target:Destination){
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

async function demoFor(env:Settings,db:D1Database,subject:string,target:Destination){
  if(!demoAccountsEnabled(env)) return null
  const row=await db.prepare('SELECT * FROM reviewer_accounts WHERE subject=?').bind(subject).first<Row>()
  const p=row && managed(env,row)
  return p && matches(p,target)?p:null
}

export async function candidates(env:Settings,db:D1Database,target:Destination){
  if(!demoAccountsEnabled(env)) return []
  const rows=await db.prepare(`SELECT r.* FROM reviewer_accounts r
    JOIN user u ON u.id=r.subject AND u.email=r.subject||'@review.invalid' AND u.emailVerified=0
    JOIN app_access_models a ON a.client_id=r.websiteClientId
    WHERE r.clientId=? AND r.resource=? AND r.disabled=0
      AND (a.model='public' OR EXISTS(SELECT 1 FROM app_subject_grants WHERE client_id=a.client_id AND subject=r.subject))
      AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=r.subject)
    ORDER BY r.subject`).bind(target.client,target.resource).all<Row>()
  return rows.results.map(r=>managed(env,r)).filter((p):p is DemoAccount=>!!p && matches(p,target))
}

type Grant={id:string;demo_proof:string|null}

async function proof(env:Settings,id:string,p:DemoAccount){
  return makeSignature(JSON.stringify(['x-auth/demo-grant/v1',id,p.subject,p.generation]),env.BETTER_AUTH_SECRET)
}

// During the transition, keep issuing IDs the previous Worker can also verify.
async function tag(env:Settings,id:string,p:DemoAccount){
  return makeSignature(JSON.stringify(['x-auth/reviewer/v2',id,p.subject,p.generation]),env.BETTER_AUTH_SECRET)
}
export async function newGrant(env:Settings,p?:DemoAccount):Promise<Grant>{
  const uuid=crypto.randomUUID()
  if(!p) return {id:uuid,demo_proof:null}
  const id=uuid+'.'+await tag(env,uuid,p)
  return {id,demo_proof:await proof(env,id,p)}
}

async function previousFormat(env:Settings,p:DemoAccount,grant:string){
  if(p.inheritedGrant && constantTimeEqual(grant,p.inheritedGrant)) return true
  const [id,signature,...rest]=grant.split('.')
  return !!signature && !rest.length && constantTimeEqual(signature,await tag(env,id,p))
}

export async function validDemoGrant(env:Settings,db:D1Database,subject:string,grant:Grant,target:Destination,
  exchange?:{pendingProof?:string}){
  if(!isDemoSubject(subject)) return true
  const p=await demoFor(env,db,subject,target)
  if(!p) return false
  if(grant.demo_proof!==null) return constantTimeEqual(grant.demo_proof,await proof(env,grant.id,p))
  if(!await previousFormat(env,p,grant.id)) return false
  // Status checks are read-only. Commit an upgrade only alongside a successful exchange.
  if(exchange) exchange.pendingProof=await proof(env,grant.id,p)
  return true
}
