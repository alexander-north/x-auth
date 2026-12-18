import {branding} from './branding.ts'
import type {Auth,Settings} from './auth.ts'

const deny=()=>Response.json({error:'Sign in again and refresh your account to continue.'},{status:403})
const json=(req:Request)=>req.headers.get('content-type')?.split(';')[0]==='application/json'

export const keyRoutes=[
  'passkey/generate-register-options','passkey/verify-registration','passkey/delete-passkey',
  'passkey/generate-authenticate-options','passkey/verify-authentication'
]
export async function security(req:Request,env:Settings & {DB:D1Database},auth:Auth){
  const url=new URL(req.url), path=url.pathname.slice(10)
  const settings=url.pathname==='/account/security'
  const post=req.method==='POST'
  if(!settings && post!==!path.includes('generate-')) return deny()
  if(post ? req.headers.get('Origin')!==env.ORIGIN||!json(req) : req.headers.get(branding(env).uiHeader)!=='1') return deny()
  if(url.search) return deny()
  if(path==='passkey/generate-authenticate-options') return auth.handler(req)
  const body=post?await req.clone().json<Record<string,unknown>>().catch(()=>null):null
  if(post&&!body) return deny()
  if(path==='passkey/verify-authentication'){
    if(!body || Object.keys(body).some(k=>k!=='response'&&k!=='oauth_query') ||
      (body.oauth_query!==undefined && typeof body.oauth_query!=='string')) return deny()
    if(typeof body?.oauth_query==='string'&&new URLSearchParams(body.oauth_query).getAll('prompt').some(v=>v.split(' ').includes('login'))) return deny()
    const response=await auth.handler(req)
    if(!response.ok) return response
    // Leave the signed OAuth redirect to Better Auth. Keep the session in HttpOnly cookies.
    const result=await response.clone().json<{redirect?:boolean}>()
    if(result.redirect) return response
    const headers=new Headers(response.headers)
    headers.delete('content-length')
    return Response.json({ok:true},{headers})
  }

  const current=await auth.api.getSession({headers:req.headers})
  if(!current?.user.emailVerified) return deny()
  const {user,session}=current
  const fresh=Date.now()-session.createdAt.getTime()<300000
  const db=env.DB
  if(!await db.prepare("SELECT 1 FROM account WHERE userId=? AND providerId='google'").bind(user.id).first()) return deny()
  const encoder=new TextEncoder()
  const key=await crypto.subtle.importKey('raw',encoder.encode(env.BETTER_AUTH_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign','verify'])
  const message=encoder.encode(JSON.stringify(['x-auth/security/v1',session.id,user.id,user.email]))
  if(settings&&!post){
    const keys=await db.prepare('SELECT id,createdAt FROM passkey WHERE userId=? ORDER BY createdAt').bind(user.id).all()
    const operator=user.id===env.ADMIN_USER_ID
    const protectedAccount=!env.ADMIN_USER_ID||operator||!await db.prepare("SELECT 1 FROM user WHERE id=? AND emailVerified=1").bind(env.ADMIN_USER_ID).first()||!!await db.prepare('SELECT 1 FROM oauthClient WHERE userId=?').bind(user.id).first()
    const proof=fresh?btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('HMAC',key,message)))):null
    return Response.json({proof,session:session.id,keys:keys.results,operator,protectedAccount})
  }
  if(!fresh) return deny()
  if(!post) return auth.handler(req)
  const proof=req.headers.get('X-Account-Proof')??''
  if(!/^[A-Za-z0-9+/]{43}=$/.test(proof)||!await crypto.subtle.verify('HMAC',key,Uint8Array.from(atob(proof),c=>c.charCodeAt(0)),message)) return deny()
  if(!settings){
    const allowed=path==='passkey/delete-passkey'?'id':'response'
    if(!body||Object.keys(body).some(k=>k!==allowed)) return deny()
    return auth.handler(req)
  }
  if(!env.ADMIN_USER_ID||user.id===env.ADMIN_USER_ID||body?.confirm!=='DELETE'||body.email!==user.email) return deny()
  const deleted=await db.prepare(`DELETE FROM user WHERE id=? AND email=? AND emailVerified=1
    AND EXISTS(SELECT 1 FROM session WHERE id=? AND userId=user.id AND expiresAt>? AND createdAt>?)
    AND EXISTS(SELECT 1 FROM account WHERE userId=user.id AND providerId='google')
    AND EXISTS(SELECT 1 FROM user AS op WHERE op.id=? AND op.emailVerified=1)
    AND NOT EXISTS(SELECT 1 FROM oauthClient WHERE userId=user.id) RETURNING id`)
    .bind(user.id,user.email,session.id,new Date().toISOString(),new Date(Date.now()-300000).toISOString(),env.ADMIN_USER_ID).first()
  if(!deleted) return deny()
  return auth.handler(new Request(env.ORIGIN+'/api/auth/sign-out',{method:'POST',
    headers:{Origin:env.ORIGIN,Cookie:req.headers.get('Cookie')??'','Content-Type':'application/json'},body:'{}'}))
}
