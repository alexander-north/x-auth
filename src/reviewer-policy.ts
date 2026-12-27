import {constantTimeEqual,makeSignature} from 'better-auth/crypto'
import type {Settings} from './auth.ts'

export const isReviewer=(id:string)=>id.startsWith('reviewer_')

type Policy={
  subject:string
  username:string
  passwordHash:string
  clientId:string
  websiteClientId:string
  resource:string
  redirectUri:string
  scopes:string[]
}

// A single private secret pins both the synthetic principal and its only destination.
// Misconfiguration must never affect the regular login path or expand permissions.
export function reviewerPolicy(env:Settings):Policy|null{
  if(env.DEMO_MODE || !env.REVIEWER_ACCESS) return null
  try{
    const p=JSON.parse(env.REVIEWER_ACCESS) as Policy
    if(!/^reviewer_[a-f0-9]{32}$/.test(p.subject) || p.subject===env.ADMIN_USER_ID ||
      !/^[a-zA-Z0-9._-]{3,80}$/.test(p.username) || typeof p.username!=='string' ||
      !/^[a-f0-9]{32}:[a-f0-9]{128}$/.test(p.passwordHash) ||
      ![p.subject,p.passwordHash,p.resource,p.websiteClientId,p.clientId,p.redirectUri].every(v=>typeof v==='string' && v.length) ||
      !Array.isArray(p.scopes) || !p.scopes.length || !p.scopes.every(s=>typeof s==='string') ||
      !env.DELEGATED_APIS?.some(api=>api.resource===p.resource && api.websiteClientId===p.websiteClientId &&
        p.scopes.every(s=>s==='offline_access' || Object.hasOwn(api.permissions,s)))) return null
    return p
  }catch{return null}
}

type Destination={client:string;resource:string;website:string;redirect:string;scope:string}
export function reviewerMatches(env:Settings,target:Destination){
  const p=reviewerPolicy(env)
  return p && target.client===p.clientId && target.website===p.websiteClientId &&
    target.resource===p.resource && target.redirect===p.redirectUri &&
    target.scope.split(' ').every(s=>p.scopes.includes(s)) ? p : null
}

// Bind the existing opaque grant ID to this credential generation. Rotating
// the verifier invalidates pending codes and tokens without changing draft ownership.
async function tag(env:Settings,id:string){
  return makeSignature(JSON.stringify(['x-auth/reviewer/v1',id,env.REVIEWER_ACCESS]),env.BETTER_AUTH_SECRET)
}
export async function newGrantId(env:Settings,subject:string){
  const id=crypto.randomUUID()
  return isReviewer(subject)?id+'.'+await tag(env,id):id
}

export async function reviewerGrant(env:Settings,subject:string,grant:string,target:Destination){
  if(!isReviewer(subject)) return true
  const [id,proof,...rest]=grant.split('.')
  return reviewerMatches(env,target)?.subject===subject && !!proof && !rest.length &&
    constantTimeEqual(proof,await tag(env,id))
}
