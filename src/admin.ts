import {branding} from './branding.ts'
import {dashboard} from './dashboard.ts'
import {createAuth, type Settings} from './auth.ts'
import {endSessions,blockAccount,unblockAccount,removePasskeys} from './accounts.ts'
import {setAccessModel, grantAccess, revokeAccess, inviteAccess, revokeInvite, type AccessModel} from './admission.ts'

// A stolen or forgotten operator session can read the dashboard but cannot change anything.
export const operatorWindowMs=15*60000
const accountActions={sessions:endSessions,block:blockAccount,unblock:unblockAccount,passkeys:removePasskeys}
const models:AccessModel[]=['private','public','invite','request']
export async function admin(request:Request, env:Settings & {DB:D1Database}, signedInAt:Date) {
  // Caller has already checked session subject. Never serve this privileged instance's HTTP handler.
  const db=env.DB
  const fresh=Date.now()-signedInAt.getTime()<operatorWindowMs
  if(request.method==='POST') {
    if(request.headers.get('Origin')!==env.ORIGIN) return new Response(null,{status:403})
    if(!fresh) return new Response('Nothing was changed. Sign in again, then reopen the dashboard.',{status:403})
    if(request.headers.get('content-type')?.split(';')[0]!=='application/x-www-form-urlencoded')
      return new Response(null,{status:415})
    const input=await request.formData()
    const field=(k:string)=>String(input.get(k)??'').trim()
    const action=field('action'), id=field('client'), target=field('target')
    const model=field('model') as AccessModel
    const invalid=()=>new Response('Invalid application settings',{status:400})
    if(action==='lookup'){
      if(!target || target.length>320) return invalid()
      const user=await db.prepare('SELECT id,email,emailVerified FROM user WHERE email=? COLLATE NOCASE')
        .bind(target).first()
      return user ? Response.json(user) : new Response('No matching account',{status:404})
    }
    if(action==='create'){
      const name=field('name')
      if(!name || name.length>100 || !models.includes(model) || !URL.canParse(field('origin'))) return invalid()
      const basePath=input.has('basePath') ? field('basePath') : '/auth'
      if(basePath!=='/auth' && basePath!=='/api/xauth') return invalid()
      const url=new URL(field('origin'))
      if(url.protocol!=='https:' || url.origin!==field('origin') || url.host.includes('*')) return invalid()
      const auth=createAuth(env,db,true)
      const client=await auth.api.adminCreateOAuthClient({headers:request.headers, body:{
        client_name:name, redirect_uris:[url.origin+basePath+'/callback'],
        token_endpoint_auth_method:'client_secret_basic', grant_types:['authorization_code'],
        response_types:['code'],scope:'openid email profile',subject_type:'public'
      }})
      await setAccessModel(db,client.client_id,model)
      return Response.json({client_id:client.client_id,client_secret:client.client_secret})
    }
    if(Object.hasOwn(accountActions,action)){
      if(!target||target===env.ADMIN_USER_ID) return invalid()
      await accountActions[action as keyof typeof accountActions](db,target)
      return Response.redirect(env.ORIGIN+'/admin#users',303)
    }
    if(!id || !target || target.length>320) return invalid()
    if(!await db.prepare('SELECT 1 FROM app_access_models WHERE client_id=?').bind(id).first()) return invalid()
    if(action==='dismiss'){
      await db.batch([
        db.prepare("INSERT INTO audit(event,subject,client) SELECT 'request.dismissed',subject,client_id FROM app_access_requests WHERE client_id=? AND subject=?").bind(id,target),
        db.prepare("DELETE FROM app_access_requests WHERE client_id=? AND subject=?").bind(id,target)
      ])
      return Response.redirect(env.ORIGIN+'/admin#apps',303)
    }
    if(action==='grant' && !await db.prepare('SELECT 1 FROM user WHERE id=? AND emailVerified=1').bind(target).first()) return invalid()
    if((action==='invite' || action==='uninvite') && !/^[^\s@]+@[^\s@]+$/.test(target)) return invalid()
    const ops={grant:grantAccess,invite:inviteAccess,uninvite:revokeInvite}
    if(action==='mode' && models.includes(target as AccessModel)) await setAccessModel(db,id,target as AccessModel)
    else if(action==='revoke') await revokeAccess(db,id,target,true)
    else if(Object.hasOwn(ops,action)) await ops[action as keyof typeof ops](db,id,target)
    else return invalid()
    return Response.redirect(env.ORIGIN+'/admin',303)
  }
  return dashboard(request,db,env.ADMIN_USER_ID!,!!env.DEMO_MODE,env.DEMO_MODE==='public',branding(env).name,!fresh)
}
