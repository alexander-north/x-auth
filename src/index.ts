import {demoConsent,demoLink} from './demo-consent.ts'
import {isDemoSubject,demoAccountsEnabled} from './demo-policy.ts'
import {branding} from './branding.ts'
import {security,keyRoutes} from './security.ts'
import {audit,bounded,refusedHeader,throttle,type Traffic} from './traffic.ts'
import {oauthProviderAuthServerMetadata,verifyOAuthQueryParams} from '@better-auth/oauth-provider'
import {createAuth,type Settings} from './auth.ts'
import {admit} from './admission.ts'
import {admin} from './admin.ts'
import {renderPage} from './ui.ts'
import {active,authorizeAPI,connections,consentContext,decide,delegation,finishExchange,invalid,
  registeredAPIs,repeated,type Exchange} from './delegation.ts'

interface Env extends Settings,Traffic { DB:D1Database; ASSETS:Fetcher }
const pages=['/','/login','/account','/privacy','/terms']
const api=new Set([...keyRoutes,
  'sign-in/social','callback/google','get-session','list-sessions','revoke-other-sessions','sign-out',
  'jwks','.well-known/openid-configuration','.well-known/oauth-authorization-server',
  'oauth2/status','oauth2/authorize','oauth2/consent','oauth2/token','oauth2/userinfo','oauth2/revoke',
  'oauth2/end-session','oauth2/end-session/confirm','oauth2/introspect','error'
])
const html=(body:string,status=200)=>new Response(body,{status,headers:{'content-type':'text/html; charset=utf-8'}})
const forbidden=()=>new Response('Access denied',{status:403})

// Only the issuer UI starts a Google redirect. Keep caller-supplied scopes,
// upstream tokens and custom authorization parameters outside that boundary.
const loginFields=new Set(['provider','callbackURL','errorCallbackURL','oauth_query'])
async function validLogin(request:Request) {
  if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json') return false
  const body=await request.clone().json<Record<string,unknown>>().catch(()=>null)
  return body?.provider==='google' && body.callbackURL==='/account' && body.errorCallbackURL==='/login'
    && Object.keys(body).every(key=>loginFields.has(key))
    && (body.oauth_query===undefined || typeof body.oauth_query==='string')
}

// Bind the rendered identity and exact signed request to the consent POST.
// A second tab can replace the issuer session while the first page stays open.
async function consentBinding(secret:string, sessionId:string, query:string) {
  const encoder=new TextEncoder()
  const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign','verify'])
  const message=JSON.stringify(['x-auth/consent/v1',sessionId,query])
  const data=encoder.encode(message)
  return {
    async sign(){
      const signature=await crypto.subtle.sign('HMAC',key,data)
      return btoa(String.fromCharCode(...new Uint8Array(signature)))
    },
    async verify(proof:string){
      if(!/^[A-Za-z0-9+/]{43}=$/.test(proof)) return false
      const signature=Uint8Array.from(atob(proof),c=>c.charCodeAt(0))
      return crypto.subtle.verify('HMAC',key,signature,data)
    }
  }
}

const browserPosts=new Set(['sign-in/social','oauth2/consent','sign-out','revoke-other-sessions'])

async function route(request:Request,env:Env) {
  const url=new URL(request.url), path=url.pathname
  if(url.origin!==env.ORIGIN) return forbidden()
  if(!['GET','POST'].includes(request.method)) return new Response(null,{status:405})
  if(path==='/ui.js') return env.ASSETS.fetch(request)
  const apis=registeredAPIs(env)
  if(pages.includes(path)){
    return html(renderPage(path,{brand:env,review:path==='/login'?await demoLink(env,url.searchParams):undefined,supportEmail:env.SUPPORT_EMAIL,demo:!!env.DEMO_MODE,workspace:env.DEMO_WORKSPACE,delegation:!!apis.length}))
  }
  const metadata=path==='/.well-known/oauth-authorization-server/api/auth'
  if(!metadata && path!=='/review' && path!=='/account/connections' && path!=='/account/security' && path!=='/health' && path!=='/admin' && path!=='/consent' &&
    !(path.startsWith('/api/auth/') && api.has(path.slice(10)))) return new Response('Not found',{status:404})
  if(path.startsWith('/api/auth/') && browserPosts.has(path.slice(10))){
    if(request.method!=='POST') return new Response(null,{status:405,headers:{Allow:'POST'}})
    if(request.headers.get('Origin')!==env.ORIGIN) return forbidden()
    if(path==='/api/auth/sign-in/social' && !await validLogin(request))
      return new Response('Invalid sign-in request',{status:400})
  }
  if(!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.DB || !(env.BETTER_AUTH_SECRET?.length>=32))
    return new Response('Service unavailable',{status:503})
  if(path==='/health'){
    await env.DB.prepare('SELECT 1 FROM operations,blocked_accounts LIMIT 1').first()
    if(apis.length) await env.DB.prepare('SELECT refresh_hash,demo_proof FROM delegated_grants,delegated_decisions LIMIT 1').first()
    if(demoAccountsEnabled(env)) await env.DB.prepare('SELECT generation,expiresAt,label FROM reviewer_accounts LIMIT 1').first()
    return Response.json({ok:true})
  }
  const oauth='/api/auth/oauth2/'
  const form=request.method==='POST' && request.headers.get('content-type')?.split(';')[0]==='application/x-www-form-urlencoded'
  const exchange:Exchange|undefined=path===oauth+'token' && form?
    {form:new URLSearchParams(await request.clone().text())}:undefined
  if(path===oauth+'status'){
    if(!apis.length || !form || url.search) return invalid()
    const token=request.headers.get('authorization')?.match(/^Bearer (\S+)$/i)?.[1]??''
    const p=new URLSearchParams(await request.text())
    if(!token || repeated(p) || !p.get('resource')) return invalid()
    const kind=await active(env,token,p.get('resource')!)
    return Response.json(kind?{active:true,account_type:kind}:{active:false})
  }
  const oauthMetadata=metadata || path==='/api/auth/.well-known/oauth-authorization-server'
  const discovery=oauthMetadata || path==='/api/auth/.well-known/openid-configuration'
  if(path==='/review') return demoConsent(request,env)
  const auth=createAuth(env,env.DB,false,{exchange,discovery})
  // A demo session is only usable inside the server-side consent call.
  const session=request.headers.has('cookie')?await auth.api.getSession({headers:request.headers}):null
  if(session && isDemoSubject(session.user.id)) return forbidden()
  if(path==='/account/connections') return apis.length?connections(request,env,auth):new Response(null,{status:404})
  if(path===oauth+'authorize'){
    if(url.searchParams.has('resource')) return authorizeAPI(request,env,auth)
    if(apis.length && !url.searchParams.get('scope')?.split(' ').includes('openid')) return invalid('invalid_scope')
  }
  if(exchange){
    const p=exchange.form
    if(repeated(p)) return invalid()
    if(p.has('resource') && !apis.some(a=>a.resource===p.get('resource'))) return invalid('invalid_target')
    return finishExchange(env.DB,exchange,await auth.handler(request))
  }
  if(path===oauth+'introspect'){
    const formBody=form?await request.clone().text():''
    const result=await auth.handler(request)
    if(!result.ok) return result
    const info=await result.clone().json<{active:boolean,jti?:string,aud?:string,scope?:string,client_id?:string}>()
    if(info.active && (info.jti || info.scope?.split(' ').includes('offline_access'))){
      const token=new URLSearchParams(formBody).get('token')
      const resource=info.jti?info.aud:await env.DB.prepare('SELECT resourceId FROM oauthClientResource WHERE clientId=?')
        .bind(info.client_id??'').first<string>('resourceId')
      if(!token || !resource || !await active(env,token,resource,!info.jti)) return Response.json({active:false})
    }
    return result
  }
  if(path==='/account/security'||keyRoutes.includes(path.slice(10))) return security(request,env,auth)
  if(path==='/api/auth/error') return Response.redirect(env.ORIGIN+'/login?error=signin',303)
  if(path==='/api/auth/get-session'||path==='/api/auth/list-sessions'){
    if(request.method!=='GET') return forbidden()
    const response=await auth.handler(request)
    if(!response.ok) return response
    type DisplaySession={id:string,createdAt:string,userAgent:string|null}
    const display=({id,createdAt,userAgent}:DisplaySession)=>({id,createdAt,userAgent})
    const headers=new Headers(response.headers)
    headers.delete('content-length')
    if(path.endsWith('/list-sessions')) return Response.json((await response.json<DisplaySession[]>()).map(display),{headers})
    const info=await response.json<{session:DisplaySession,user:{name:string,email:string}}|null>()
    return Response.json(info?{session:display(info.session),user:{name:info.user.name,email:info.user.email}}:null,{headers})
  }
  if(oauthMetadata){
    const result=await oauthProviderAuthServerMetadata(auth)(request)
    if(!apis.length || !result.ok) return result
    const info=await result.json<Record<string,unknown>>()
    // MCP uses OAuth discovery. Leave the separate website OIDC document intact.
    return Response.json({...info,scopes_supported:[...new Set(apis.flatMap(api=>Object.keys(api.permissions))),'offline_access'],
      grant_types_supported:['authorization_code','refresh_token'],token_endpoint_auth_methods_supported:['client_secret_basic','client_secret_post','none'],
      delegated_status_endpoint:env.ORIGIN+oauth+'status'})
  }
  if(path==='/api/auth/oauth2/consent'){
    const proof=request.headers.get('X-Auth-Consent')
    if(!proof || request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')
      return forbidden()
    const body=await request.clone().json<Record<string,unknown>>().catch(()=>null)
    if(typeof body?.oauth_query!=='string' || typeof body.accept!=='boolean' ||
        Object.keys(body).some(k=>k!=='accept' && k!=='oauth_query')) return forbidden()
    if(!session) return forbidden()
    const params=new URLSearchParams(body.oauth_query)
    const link=params.has('resource')?await delegation(env,params):null
    if(params.has('resource') && !link) return forbidden()
    const binding=await consentBinding(env.BETTER_AUTH_SECRET,session.session.id,
      link?consentContext(body.oauth_query,link):body.oauth_query)
    if(!await binding.verify(proof)) return forbidden()
    if(link) return decide(env,link,session.user,session.session.id,params,body.accept,()=>auth.handler(request))
    // Better Auth still verifies the provider signature and expiry before saving consent.
    const result=await auth.handler(request)
    if(result.ok && !body.accept){
      await env.DB.prepare("INSERT INTO audit(event,subject) SELECT 'consent.declined',id FROM user WHERE id=?")
        .bind(session.user.id).run().catch(()=>console.error('Audit write failed'))
    }
    return result
  }
  if(path==='/admin' || path==='/consent') {
    if(!session) return Response.redirect(env.ORIGIN+'/login',303)
    const {user}=session
    if(path==='/admin'){
      if(!user.emailVerified || !env.ADMIN_USER_ID || user.id!==env.ADMIN_USER_ID) return forbidden()
      return admin(request,env,session.session.createdAt)
    }
    const params=url.searchParams
    const signed=new Set(['sig','ba_param',...params.getAll('ba_param')])
    const query=new URLSearchParams([...params].filter(([key])=>signed.has(key)))
    if(!await verifyOAuthQueryParams(query.toString(),(await auth.$context).secret)) return forbidden()
    const id=query.get('client_id'), destination=query.get('redirect_uri')
    if(['client_id','redirect_uri','scope','resource'].some(key=>query.getAll(key).length>1)) return forbidden()
    if(!id || !destination || query.has('claims')) return forbidden()
    const client=await auth.api.getOAuthClientPublic({headers:request.headers,query:{client_id:id}})
    const link=query.has('resource')?await delegation(env,query):null
    if(query.has('resource') && !link) return forbidden()
    const review=link?await demoLink(env,query):undefined
    const website=link?.api.websiteClientId??id
    if(!await admit(env.DB,website,user)){
      const model=await env.DB.prepare('SELECT model FROM app_access_models WHERE client_id=?').bind(website).first<string>('model')
      // Keep the signed request so another account can finish it. Reloading checks access again.
      const page=html(renderPage('/consent',{brand:env,review,demo:!!env.DEMO_MODE,refusal:{pending:model==='request',email:user.email,
        applicationName:client.client_name??undefined,switchAccount:'/login?'+query}}),403)
      page.headers.set(refusedHeader,'1')
      return page
    }
    const binding=await consentBinding(env.BETTER_AUTH_SECRET,session.session.id,link?consentContext(query.toString(),link):query.toString())
    const proof=await binding.sign()
    return html(renderPage('/consent',{brand:env,review,demo:!!env.DEMO_MODE,consent:{proof,email:user.email,clientId:id,applicationName:client.client_name??undefined,
      api:link?.api,destination:new URL(destination).host,scopes:(query.get('scope')||'').split(' ')}}))
  }
  return auth.handler(request)
}

export default {
  async fetch(request:Request,env:Env,ctx?:ExecutionContext) {
    let result:Response
    try {
      if(await throttle(request,env)) result=new Response('Too many requests. Try again in a minute.',{status:429,headers:{'Retry-After':'60'}})
      else {
        const limited=await bounded(request)
        result=limited?await route(limited,env):new Response('Request too large',{status:413})
      }
    }catch{result=new Response(null,{status:500})}
    const ref=result.status>=500?crypto.randomUUID().slice(0,12):null
    if(ref) result=Response.json({error:'temporarily_unavailable',reference:ref},{status:result.status,headers:{'Retry-After':'30'}})
    const log=audit(env.DB,request,result,ref,env.AUDIT_LIMIT).catch(()=>console.error('Audit write failed'))
    if(ctx) ctx.waitUntil(log)
    else await log
    const navigation=request.method==='GET'&&request.headers.get('accept')?.includes('text/html')
    if(navigation&&!result.headers.has(refusedHeader)&&[400,401,403,429,500,503].includes(result.status)){
      const help=result.status===429?'Wait one minute before trying again.':result.status===403?
        'Check that you are signed in with the correct account, then restart from the app.':
        'Please try again from the app. If the problem continues, contact your administrator.'
      const page=html('<!doctype html><meta name="viewport" content="width=device-width"><title>'+branding(env).name+'</title>'+
        '<main style="font:17px/1.6 system-ui;color:#183052;max-width:34rem;margin:10vh auto;padding:1rem"><h1>Unable to continue</h1><p>'+
        help+'</p>'+(ref?'<p>Reference '+ref+'</p>':'')+'<a href="/account">Check your account</a></main>',result.status)
      if(result.headers.has('Retry-After')) page.headers.set('Retry-After',result.headers.get('Retry-After')!)
      result=page
    }
    const out=new Response(result.body,result)
    out.headers.delete(refusedHeader)
    out.headers.set('Cache-Control','no-store')
    // Native same-origin form POSTs need Origin for the admin CSRF check.
    out.headers.set('Referrer-Policy',new URL(request.url).pathname==='/admin'?'same-origin':'no-referrer')
    out.headers.set('X-Content-Type-Options','nosniff')
    out.headers.set('Strict-Transport-Security','max-age=31536000')
    out.headers.set('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; style-src 'self' 'unsafe-inline'; form-action 'self'")
    return out
  }
}
