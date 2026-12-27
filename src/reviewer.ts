import {constantTimeEqual,makeSignature,verifyPassword} from 'better-auth/crypto'
import {verifyOAuthQueryParams} from '@better-auth/oauth-provider'
import type {Auth,Settings} from './auth.ts'
import {consentContext,decide,delegation,destination} from './delegation.ts'
import {reviewerMatches,reviewerPolicy} from './reviewer-policy.ts'
import {isBlocked} from './accounts.ts'
import {renderPage} from './ui.ts'

type Env=Settings & {DB:D1Database;INTERACTIVE?:RateLimit}

async function invitation(env:Env,params:URLSearchParams){
  const policy=reviewerPolicy(env)
  if(!env.INTERACTIVE || !policy || params.get('client_id')!==policy.clientId || !params.get('state') ||
    params.get('response_type')!=='code' || params.get('code_challenge_method')!=='S256' ||
    !/^[\w-]{43}$/.test(params.get('code_challenge')??'') ||
    !params.get('prompt')?.split(' ').includes('consent') ||
    ['claims','request','request_uri'].some(k=>params.has(k))) return null
  for(const key of params.keys()) if(key!=='ba_param' && params.getAll(key).length!==1) return null
  if(!await verifyOAuthQueryParams(params.toString(),env.BETTER_AUTH_SECRET)) return null
  const link=await delegation(env,params)
  if(!link || !reviewerMatches(env,destination(link)) || await isBlocked(env.DB,policy.subject)) return null
  return {policy,link}
}

export async function reviewLink(env:Env,params:URLSearchParams){
  return await invitation(env,params)?'/review?'+params:undefined
}

export async function review(request:Request,env:Env,auth:Auth){
  const deny=()=>new Response(null,{status:403})
  const query=new URL(request.url).searchParams
  const invite=await invitation(env,query)
  if(!invite) return deny()
  const {link,policy}=invite
  const proof=await makeSignature(JSON.stringify(['x-auth/reviewer-consent/v1',env.REVIEWER_ACCESS,
    consentContext(query.toString(),link)]),env.BETTER_AUTH_SECRET)
  if(request.method==='GET'){
    return new Response(renderPage('/review',{brand:env,consent:{
      proof,email:'Sample reviewer',clientId:link.client,applicationName:link.name,api:link.api,
      destination:new URL(link.redirect).host,scopes:link.scope.split(' ')
    }}),{headers:{'Content-Type':'text/html; charset=utf-8'}})
  }
  if(request.headers.get('origin')!==env.ORIGIN || request.headers.get('content-type')!=='application/json' ||
    !constantTimeEqual(request.headers.get('X-Auth-Consent')??'',proof)) return deny()
  const body=await request.json<{accept:boolean,username:string,password:string}>().catch(()=>null)
  if(typeof body?.accept!=='boolean' || Object.keys(body).some(k=>!['accept','username','password'].includes(k))) return deny()

  // Consume the same signed request for either outcome, even when the browser
  // already has an unrelated SSO session. Never forward that session or return a cookie.
  const subject=policy.subject
  if(!body.accept){
    return decide(env,link,{id:subject,email:'',emailVerified:false},'',query,false,async()=>{
      const url=new URL(link.redirect)
      url.searchParams.set('error','access_denied')
      url.searchParams.set('state',query.get('state')!)
      url.searchParams.set('iss',env.ORIGIN+'/api/auth')
      return Response.json({url:url.href,redirect:true})
    })
  }
  if(typeof body.password!=='string' || body.password.length<24 || body.password.length>128 ||
    typeof body.username!=='string' || body.username.length>80 ||
    !await verifyPassword({hash:policy.passwordHash,password:body.password}) ||
    !constantTimeEqual(body.username,policy.username)) return deny()

  const email=subject+'@review.invalid'
  const db=env.DB, now=new Date().toISOString()
  // The provider needs a user and live session for code redemption. These are
  // server-side only. No credential account, normal sign-in or browser cookie.
  await db.prepare(`INSERT OR IGNORE INTO user(id,name,email,emailVerified,createdAt,updatedAt)
    VALUES(?,'Sample reviewer',?,0,?,?)`).bind(subject,email,now,now).run()
  const id=crypto.randomUUID(), token=crypto.randomUUID()
  const inserted=await db.prepare(`INSERT INTO session(id,token,userId,createdAt,updatedAt,expiresAt)
    SELECT ?,?,id,?,?,? FROM user WHERE id=? AND email=? AND emailVerified=0
      AND NOT EXISTS(SELECT 1 FROM account WHERE userId=user.id)
      AND NOT EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=user.id)`)
    .bind(id,token,now,now,new Date(Date.now()+15*60000).toISOString(),subject,email).run()
  if(!inserted.meta.changes) return deny()
  let keep=false
  try{
    const response=await decide(env,link,{id:subject,email,emailVerified:false},id,query,true,async()=>{
      const ctx=await auth.$context
      const signed=token+'.'+await makeSignature(token,ctx.secret)
      return auth.handler(new Request(env.ORIGIN+'/api/auth/oauth2/consent',{
        method:'POST',headers:{Origin:env.ORIGIN,'Content-Type':'application/json',
          Cookie:ctx.authCookies.sessionToken.name+'='+encodeURIComponent(signed)},
        body:JSON.stringify({accept:true,oauth_query:query.toString()})
      }))
    })
    if(!response.ok) return deny()
    const {url}=await response.json<{url:string}>()
    keep=true
    return Response.json({url,redirect:true})
  }finally{
    if(!keep) await db.prepare('DELETE FROM session WHERE id=?').bind(id).run()
  }
}
