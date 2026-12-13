export interface Traffic { INTERACTIVE?:RateLimit; PROTOCOL?:RateLimit; AUDIT_LIMIT?:RateLimit }

const actions:Record<string,string>={
  '/health':'health','/admin':'operator','/consent':'consent.view','/account/security':'security',
  '/api/auth/sign-in/social':'google.start','/api/auth/callback/google':'google.return',
  '/api/auth/sign-out':'logout','/api/auth/revoke-other-sessions':'session.endOthers',
  '/api/auth/oauth2/authorize':'authorize','/api/auth/oauth2/token':'exchange',
  '/api/auth/oauth2/userinfo':'userinfo','/api/auth/oauth2/revoke':'revocation',
  '/api/auth/oauth2/introspect':'introspection','/api/auth/oauth2/consent':'consent.reply',
  '/api/auth/oauth2/end-session':'logout.start','/api/auth/oauth2/end-session/confirm':'logout.confirm',
  '/api/auth/passkey/verify-authentication':'passkey.login',
  '/api/auth/passkey/verify-registration':'passkey.register',
  '/api/auth/passkey/delete-passkey':'passkey.delete',
  '/api/auth/passkey/generate-register-options':'passkey.createOptions',
  '/api/auth/passkey/generate-authenticate-options':'passkey.loginOptions',
}
export async function throttle(req:Request,env:Traffic){
  const path=new URL(req.url).pathname
  if(!path.startsWith('/api/auth/') && !Object.hasOwn(actions,path)) return false
  const action=actions[path]??'read'
  const interactive=action.startsWith('passkey.') || ['operator','security','google.start','consent.reply','logout','session.endOthers'].includes(action)
  const bucket=interactive?env.INTERACTIVE:env.PROTOCOL
  if(!bucket) return false
  const key=action+':'+(req.headers.get('cf-connecting-ip')||'unknown')
  return !(await bucket.limit({key})).success
}

// Do not trust Content-Length alone for chunked uploads.
export async function bounded(req:Request){
  if(req.method!=='POST'||!req.body) return req
  const limit=65536
  if(Number(req.headers.get('content-length'))>limit) return null
  const reader=req.body.getReader(), bytes=new Uint8Array(limit)
  let size=0
  for(;;){
    const part=await reader.read()
    if(part.done) break
    if(size+part.value.length>limit){ void reader.cancel();return null }
    bytes.set(part.value,size)
    size+=part.value.length
  }
  return new Request(req.url,{method:'POST',headers:req.headers,body:bytes.slice(0,size)})
}

// Fixed vocabulary only. Never include caller text, URLs, headers, bodies or exceptions.
export async function audit(db:D1Database,req:Request,res:Response,ref:string|null,limiter?:RateLimit){
  const path=new URL(req.url).pathname, status=res.status
  if(!Object.hasOwn(actions,path)&&status<500) return
  if(status===429 && limiter && !(await limiter.limit({key:'throttle'})).success) return
  if(status<400 && (path==='/health'||path==='/account/security'||path.includes('generate-')||path==='/admin'&&req.method==='GET')) return
  let event=actions[path]??'service'
  const location=res.headers.get('location')
  if(status===429) event='throttled'
  else if(status>=400) event+='.failed'
  else if(location){
    const target=new URL(location,req.url)
    event+=target.searchParams.has('error')?'.error':target.pathname==='/access'?'.blocked':'.redirect'
  }else event+='.response'
  await db.prepare('INSERT INTO audit(event,status,ref) VALUES (?,?,?)').bind(event,status,ref).run()
}
