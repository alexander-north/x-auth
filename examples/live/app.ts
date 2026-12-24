import {authPaths,createAuthClient,type AuthEnvironment} from '../../packages/client/src/index.ts'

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
function page(env:Env,signed:boolean,failed=false){
  const first=env.APP==='workspace'
  const title=first?'Workspace':'Analytics', next=first?'Analytics':'Workspace'
  const home=new URL(env.ISSUER).origin
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} · XAuth Live Demo</title>
<style>
*{box-sizing:border-box}body{background:#f3f6fc;color:#10264b;font:16px/1.55 system-ui;margin:0}
main{max-width:39rem;width:92%;margin:7vh auto;padding:clamp(20px,5vw,44px);background:white;border-radius:24px;border:1px solid #d5e0f1}
header,nav{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}
header{font-size:.9rem;font-weight:650}header span{color:${signed?'#0e7453':'#465775'};background:${signed?'#dcf8eb':'#edf1f8'};padding:4px 12px;border-radius:99px}
h1{font-size:clamp(2rem,7vw,3.4rem);letter-spacing:-.05em;line-height:1.1;margin:36px 0 12px}
p,li{color:#45607a}a{color:#1850bb}a,button{font-weight:600}
.primary,button{display:inline-block;padding:12px 18px;border-radius:12px;text-decoration:none;font-size:1rem;cursor:pointer}
.primary{background:#184fdb;color:white}button{border:1px solid #b8cbe9;background:white;color:#244475}
nav{justify-content:start;margin-top:24px}h2{font-size:1rem;margin-top:30px}ol{padding-left:22px}
footer{border-top:1px solid #dde5f0;margin-top:30px;padding-top:18px;font-size:.9rem}
</style>
<main><header><a href="${home}/">XAuth Live Demo</a><span>${signed?'Signed in':'Signed out'}</span></header>
<h1>${title}</h1>
${failed?'<p role="alert">Sign-in did not finish. Retry from this app or return to your demo account.</p>':''}
<p>${signed?`Your local session lasts up to 30 minutes. Open ${next} to try single sign-on. You may still need to approve access.`:
'Use your demo account to try single sign-on. Start with Google or use a passkey you registered here.'}</p>
<nav>${signed?`<a class="primary" href="${env.OTHER_ORIGIN}/">Open ${next} →</a>
<form method="post" action="${authPaths.logout}"><button>Sign out of ${title}</button></form>`:
`<a class="primary" href="${authPaths.login}">Sign in with XAuth →</a><a href="${env.OTHER_ORIGIN}/">Open ${next}</a>`}</nav>
<h2>Session activity</h2>
${signed?`<ol><li>XAuth confirmed your identity for ${title}.</li><li>${title} verified the signed ID token.</li><li>Your encrypted session passed the demo account check.</li></ol>`:
`<p>There’s no active session in ${title}. Signing out here leaves ${next} and XAuth unchanged.</p>`}
<footer><a href="${home}/account">Manage passkeys and sessions</a> · <a href="${home}/privacy">Privacy</a></footer>
</main></html>`,{headers,status:failed?400:200})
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
      if(!handled && (url.pathname!=='/'||request.method!=='GET'))return new Response(null,{status:404})
      const session=await auth.getSession(request)
      const signed=!!session && await env.SESSIONS.valid(session.sub,session.expiresAt-age)
      const response=page(env,signed,!!handled)
      if(handled){
        for(const value of handled.headers.getSetCookie())response.headers.append('Set-Cookie',value)
        response.headers.set('Referrer-Policy','no-referrer')
      }
      return response
    }catch{return new Response('Demo temporarily unavailable. Try again shortly.',{status:503,headers})}
  }
}
