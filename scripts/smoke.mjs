import {Miniflare,convertV4MiniflareOptions} from 'miniflare'
import {readFileSync} from 'node:fs'
const ORIGIN='https://auth.example.com'
const mf=new Miniflare(convertV4MiniflareOptions({modules:true,scriptPath:'.wrangler/smoke/index.js',compatibilityDate:'2026-04-01',compatibilityFlags:['nodejs_compat'],cf:false,d1Databases:['DB'],bindings:{ORIGIN,BETTER_AUTH_SECRET:crypto.randomUUID()+crypto.randomUUID(),GOOGLE_CLIENT_ID:'fixture',GOOGLE_CLIENT_SECRET:'fixture'}}))
try {
 const db=await mf.getD1Database('DB')
 for(const file of ['0001_identity','0002_admission','0003_passkeys','0004_operations','0005_account_controls','0006_delegation','0007_delegated_refresh']){
  const sql=readFileSync('migrations/'+file+'.sql','utf8')
  await db.batch(sql.split(/^000[4567]/.test(file)?/;\r?\n(?=CREATE |ALTER |UPDATE |DROP |INSERT |$)/:';').filter(stmt=>stmt.trim()).map(stmt=>db.prepare(stmt)))
 }
 for(const path of ['/health','/login','/api/auth/passkey/generate-authenticate-options','/api/auth/.well-known/openid-configuration','/api/auth/jwks','/api/auth/get-session']){
  const res=await mf.dispatchFetch(ORIGIN+path,{headers:{'X-XAuth':'1'}})
  console.log(path,res.status,res.headers.get('content-type'))
  if(!res.ok || !res.headers.get('strict-transport-security')) process.exitCode=1
  await res.text()
 }
 const res=await mf.dispatchFetch(ORIGIN+'/api/auth/sign-in/social',{method:'POST',headers:{Origin:ORIGIN,'content-type':'application/json'},
    body:JSON.stringify({provider:'google',callbackURL:'/account',errorCallbackURL:'/login'})})
 if(!res.ok || new URL((await res.json()).url).hostname!=='accounts.google.com') throw Error('Google redirect failed')
 console.log('Google redirect prepared with disposable credentials')
}finally {await mf.dispose()}
