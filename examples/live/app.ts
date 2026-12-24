import {authPaths,createAuthClient,type AuthEnvironment,type Session} from '../../packages/client/src/index.ts'
import {appPage,identity,timeLeft} from '../page.ts'

interface Env extends AuthEnvironment {
  APP:'workspace'|'analytics'
  OTHER_ORIGIN:string
  SESSIONS:{valid(subject:string,issued:number):Promise<boolean>}
  REQUESTS:RateLimit
}
const age=1800
const headers={
  'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store',
  'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'Referrer-Policy':'same-origin','X-Content-Type-Options':'nosniff','X-Robots-Tag':'noindex',
  'Strict-Transport-Security':'max-age=31536000'
}
const brand='XAuth Live Demo'
function page(env:Env,session:Session|undefined,failed=false){
  const second=env.APP==='analytics'
  const title=second?'Analytics':'Workspace', next=second?'Workspace':'Analytics'
  const home=new URL(env.ISSUER).origin
  const alert=failed?'<p class="alert" role="alert">Sign-in didn’t finish. You can try again.</p>':''
  const body=session?`${alert}${identity(session)}
<p>This ${title} session ends in ${timeLeft(session.expiresAt)}. ${next} keeps its own session, so signing out here won’t sign you out there.</p>
<div class="actions"><a class="button primary" href="${env.OTHER_ORIGIN}/">Open ${next}</a>
<form method="post" action="${authPaths.logout}"><button class="button">Sign out of ${title}</button></form></div>
<div class="steps"><h2>How you got in</h2><ol><li>XAuth confirmed who you are.</li>
<li>${title} verified the signed ID token and started its own session.</li>
<li>${title} checked that your demo account is still active. It does this on every visit.</li></ol></div>`:
`${alert}<p>${title} uses XAuth for sign-in and keeps its own session.</p>
<div class="actions"><a class="button primary" href="${authPaths.login}">Sign in with XAuth</a><a class="button" href="${env.OTHER_ORIGIN}/">Open ${next}</a></div>
<div class="steps"><h2>Try single sign-on</h2><ol><li>Sign in to ${title} with Google, or a passkey you added in this demo.</li>
<li>Open ${next} and choose Sign in. It reuses your XAuth sign-in, though you may need to approve access.</li>
<li>Sign out of one app. The other stays signed in.</li></ol></div>`
  return new Response(appPage({app:title,brand,home:home+'/',second,signedIn:!!session,body,
    heading:`${session?'You’re signed in':'Sign in'} to ${title}`,
    footer:`<a href="${home}/account">Manage your demo account</a><a href="${home}/privacy">Privacy</a>`
  }),{headers,status:failed?400:200})
}

export default {
  async fetch(request:Request,env:Env){
    try{
      const url=new URL(request.url)
      if(url.origin!==env.APP_ORIGIN || !/^https:\/\/[a-z0-9.-]+$/.test(env.OTHER_ORIGIN))
        return new Response(null,{status:403})
      if(!(await env.REQUESTS.limit({key:request.headers.get('cf-connecting-ip')??'unknown'})).success)
        return new Response('Please try again in a minute.',{status:429,headers:{'Retry-After':'60'}})
      const auth=createAuthClient(env,{sessionMaxAge:age})
      const handled=await auth.handle(request)
      if(handled && !(url.pathname===authPaths.callback && handled.status>=400))return handled
      if(!handled && (url.pathname!=='/'||request.method!=='GET')){
        const app=env.APP==='analytics'?'Analytics':'Workspace'
        return new Response(appPage({app,brand,second:env.APP==='analytics',heading:'Page not found',
          body:`<div class="actions"><a class="button primary" href="/">Return to ${app}</a></div>`}),{status:404,headers})
      }
      const session=await auth.getSession(request)
      const signed=!!session && await env.SESSIONS.valid(session.sub,session.expiresAt-age)
      const response=page(env,signed?session:undefined,!!handled)
      if(handled){
        for(const value of handled.headers.getSetCookie())response.headers.append('Set-Cookie',value)
        response.headers.set('Referrer-Policy','no-referrer')
      }
      return response
    }catch{return new Response('Demo temporarily unavailable. Try again shortly.',{status:503,headers})}
  }
}
