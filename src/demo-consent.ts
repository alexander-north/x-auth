import {constantTimeEqual,makeSignature,verifyPassword} from 'better-auth/crypto'
import {verifyOAuthQueryParams} from '@better-auth/oauth-provider'
import {createAuth,type Settings} from './auth.ts'
import {consentContext,decide,delegation,destination} from './delegation.ts'
import {candidates,demoAccountsEnabled} from './demo-policy.ts'
import {renderPage} from './ui.ts'

type Env=Settings & {DB:D1Database;INTERACTIVE?:RateLimit}

async function invitation(env:Env,params:URLSearchParams){
  if(!env.INTERACTIVE || !demoAccountsEnabled(env) || !params.get('client_id') || !params.get('state') ||
    params.get('response_type')!=='code' || params.get('code_challenge_method')!=='S256' ||
    !/^[\w-]{43}$/.test(params.get('code_challenge')??'') ||
    !params.get('prompt')?.split(' ').includes('consent') ||
    ['claims','request','request_uri'].some(k=>params.has(k))) return null
  for(const key of params.keys()) if(key!=='ba_param' && params.getAll(key).length!==1) return null
  if(!await verifyOAuthQueryParams(params.toString(),env.BETTER_AUTH_SECRET)) return null
  const link=await delegation(env,params)
  if(!link) return null
  const policies=await candidates(env,env.DB,destination(link))
  return policies.length?{policies,link}:null
}

export async function demoLink(env:Env,params:URLSearchParams){
  return await invitation(env,params)?'/review?'+params:undefined
}

export async function demoConsent(request:Request,env:Env){
  const deny=()=>new Response(null,{status:403})
  const query=new URL(request.url).searchParams
  const invite=await invitation(env,query)
  if(!invite) return deny()
  const {link,policies}=invite
  const proof=await makeSignature(JSON.stringify(['x-auth/reviewer-consent/v2',
    policies.map(p=>[p.subject,p.generation || env.REVIEWER_ACCESS]),
    consentContext(query.toString(),link)]),env.BETTER_AUTH_SECRET)
  if(request.method==='GET'){
    return new Response(renderPage('/review',{brand:env,consent:{
      proof,email:'Demo account',clientId:link.client,applicationName:link.name,api:link.api,
      destination:new URL(link.redirect).host,scopes:link.scope.split(' ')
    }}),{headers:{'Content-Type':'text/html; charset=utf-8'}})
  }
  if(request.headers.get('origin')!==env.ORIGIN || request.headers.get('content-type')!=='application/json' ||
    !constantTimeEqual(request.headers.get('X-Auth-Consent')??'',proof)) return deny()
  const body=await request.json<{accept:boolean,username:string,password:string}>().catch(()=>null)
  if(typeof body?.accept!=='boolean' || Object.keys(body).some(k=>!['accept','username','password'].includes(k))) return deny()

  // Consume the same signed request for either outcome, even when the browser
  // already has an unrelated SSO session. Never forward that session or return a cookie.
  if(!body.accept){
    return decide(env,link,{id:'reviewer_anonymous',email:'',emailVerified:false},'',query,false,async()=>{
      const url=new URL(link.redirect)
      url.searchParams.set('error','access_denied')
      url.searchParams.set('state',query.get('state')!)
      url.searchParams.set('iss',env.ORIGIN+'/api/auth')
      return Response.json({url:url.href,redirect:true})
    })
  }
  if(typeof body.password!=='string' || body.password.length<24 || body.password.length>128 ||
    typeof body.username!=='string' || body.username.length>80) return deny()
  const policy=policies.find(p=>constantTimeEqual(body.username,p.username))
  // Exactly one password check even for an unknown login. Never try another account.
  if(!await verifyPassword({hash:(policy??policies[0]).passwordHash,password:body.password}) || !policy) return deny()
  const subject=policy.subject

  const auth=createAuth(env,env.DB,false,{review:{
    subject,legacy:!policy.generation,query:query.toString(),
    complete:(id,submit)=>decide(env,link,{id:subject,email:'',emailVerified:false},id,query,true,submit,policy)
  }})
  return auth.api.approveDemo({asResponse:true})
}
