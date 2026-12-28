import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers'
import {isWebsiteSubject} from '../../packages/client/src/index.ts'
import issuer from '../../src/index.ts'
import {createAuth} from '../../src/auth.ts'
import {active,cleanupDemo,resetDemo} from './maintenance.ts'

type Env=Parameters<typeof issuer.fetch>[1] & { GOOGLE_SITE_VERIFICATION?:string; CLOCK:DurableObjectNamespace<DemoClock>; DEMO_MODE:'setup'|'public'|'paused' }

// Only the two demo Workers receive this named service binding.
export class DemoSessions extends WorkerEntrypoint<Env> {
  async valid(subject:string,issued:number){
    const allowed=this.env.DEMO_MODE==='public'||(this.env.DEMO_MODE==='setup'&&subject===this.env.ADMIN_USER_ID)
    return allowed && active(this.env,subject,issued)
  }
}

async function reset(req:Request,env:Env){
  const deny=()=>new Response('Sign in again to reset your demo.',{status:403})
  if(req.method!=='POST'||req.headers.get('Origin')!==env.ORIGIN||req.headers.get('X-XAuth')!=='1')return deny()
  const current=await createAuth(env,env.DB).api.getSession({headers:req.headers})
  if(!current?.user.emailVerified || !isWebsiteSubject(current.user.id))return deny()
  const sub=current.user.id
  await resetDemo(env.DB,sub)
  return new Response(null,{status:204,headers:{'Cache-Control':'no-store'}})
}

// A singleton alarm avoids consuming a shared Worker cron slot.
export class DemoClock extends DurableObject<Env> {
  async ensure(){
    if(await this.ctx.storage.getAlarm()===null) await this.ctx.storage.setAlarm(Date.now()+5000)
    return await this.ctx.storage.getAlarm()
  }
  async alarm(){
    await this.ctx.storage.setAlarm(Date.now()+15*60_000)
    if(this.env.ADMIN_USER_ID)await cleanupDemo(this.env)
  }
}

export default {
  async fetch(req:Request,env:Env,ctx:ExecutionContext){
    const url=new URL(req.url)
    if(url.origin!==env.ORIGIN)return new Response(null,{status:403})
    if(env.ADMIN_USER_ID && ['/health','/login','/admin'].includes(url.pathname)){
      const next=await env.CLOCK.getByName('maintenance').ensure()
      if(!next)return new Response('Maintenance unavailable',{status:503})
    }
    if(env.DEMO_MODE==='public' && ['/health','/api/auth/sign-in/social','/api/auth/callback/google'].includes(url.pathname)){
      const ready=await env.DB.prepare(`SELECT 1 FROM demo_origin WHERE origin=?
        AND EXISTS (SELECT 1 FROM operations WHERE job='cleanup' AND succeeded>unixepoch()-1800 AND failed IS NULL)
        AND EXISTS (SELECT 1 FROM user WHERE id=? AND emailVerified=1)`)
        .bind(env.ORIGIN,env.ADMIN_USER_ID??'').first()
      if(!ready)return new Response('Enrollment paused during maintenance.',{status:503})
    }
    const publicPage=['/','/terms','/privacy'].includes(url.pathname)
    if(!publicPage && !(env.DEMO_MODE==='setup' && env.SUPPORT_EMAIL ||
        env.DEMO_MODE==='public' && env.ADMIN_USER_ID && env.SUPPORT_EMAIL))
      return new Response('Live demo paused.',{status:503})
    if(url.pathname==='/demo/end'){
      if(env.INTERACTIVE && !(await env.INTERACTIVE.limit({key:'reset:'+(req.headers.get('cf-connecting-ip')||'unknown')})).success)
        return new Response(null,{status:429})
      return reset(req,env)
    }
    // Freeze browser registration after the two operator-controlled clients are created.
    if(url.pathname==='/admin' && req.method==='POST' && env.DEMO_MODE!=='setup')
      return new Response('Demo administration is read-only.',{status:403})
    const response=await issuer.fetch(req,env,ctx)
    const tag=env.GOOGLE_SITE_VERIFICATION
    if(url.pathname==='/' && response.ok && tag && /^[A-Za-z0-9_-]{20,100}$/.test(tag)){
      return new HTMLRewriter().on('head',{element(head){
        head.prepend(`<meta name="google-site-verification" content="${tag}">`,{html:true})
      }}).transform(response)
    }
    return response
  }
}
