import assert from 'node:assert/strict'
import {Miniflare} from 'miniflare'
import {readFileSync} from 'node:fs'
import {randomBytes} from 'node:crypto'
import {betterAuth} from 'better-auth'
import {createAuth} from '../src/auth.ts'
import worker from '../src/index.ts'

export const ORIGIN='https://auth.example.com'
export const env={ORIGIN,SUPPORT_EMAIL:'support@example.com',GOOGLE_CLIENT_ID:'example',GOOGLE_CLIENT_SECRET:'example',BETTER_AUTH_SECRET:randomBytes(48).toString('hex')}

export async function fixture(t){
  const mf=new Miniflare({cf:false,workers:[{config:{
    name:'issuer',compatibilityDate:'2026-04-01',
    manifest:{mainModule:'fixture.mjs',modules:{'fixture.mjs':{type:'esm',contents:'export default {}'}}},
    env:{DB:{type:'d1',id:'DB'}}
  }}]})
  t.after(()=>mf.dispose())
  const db=await mf.getD1Database('DB')
  for(const file of ['0001_identity','0002_admission','0003_passkeys','0004_operations','0005_account_controls','0006_delegation','0007_delegated_refresh','0008_reviewers','0009_demo_accounts','0010_demo_proof','0011_retire_inherited_grant']){
    const sql=readFileSync(new URL('../migrations/'+file+'.sql',import.meta.url),'utf8')
    await db.batch(sql.split(file>='0004'?/;\r?\n(?=CREATE |ALTER |UPDATE |DROP |INSERT |$)/:';').filter(stmt=>stmt.trim()).map(stmt=>db.prepare(stmt)))
  }
  // Passwords are enabled on this disposable test instance solely to create a test session.
  const auth=betterAuth({...createAuth(env,db,true).options,emailAndPassword:{enabled:true}})
  const endpoint=ORIGIN+'/api/auth'
  const resp=await auth.api.signUpEmail({body:{email:'fixture@example.com',password:randomBytes(20).toString('hex'),name:'Test'},asResponse:true})
  assert.equal(resp.status,200)
  const headers={cookie:resp.headers.getSetCookie().map(v=>v.split(';')[0]).join('; '),origin:ORIGIN}
  const {user}=await resp.json()
  return {auth,db,headers,endpoint,user}
}

// Complete the real Google callback against a synthetic token response.
let visitor=0
const part=value=>Buffer.from(JSON.stringify(value)).toString('base64url')
export async function googleSignIn(settings,identity,{query,cookie}={}){
  const real=globalThis.fetch, now=Math.floor(Date.now()/1000)
  // Better Auth allows three sign-in starts per address in ten seconds.
  const ip={'cf-connecting-ip':'198.51.100.'+(++visitor)}, headers={origin:ORIGIN,'content-type':'application/json',...(cookie&&{cookie}),...ip}
  const cookies=res=>res.headers.getSetCookie().map(v=>v.split(';')[0]).join('; ')
  // A newer cookie replaces an older one with the same name, as in a browser.
  const merge=(...jars)=>[...new Map(jars.filter(Boolean).flatMap(jar=>jar.split('; ')).map(c=>[c.split('=')[0],c])).values()].join('; ')
  globalThis.fetch=async(url,init)=>{
    if(!String(url?.url??url).startsWith('https://oauth2.googleapis.com/token')) return real(url,init)
    const claims={iss:'https://accounts.google.com',aud:env.GOOGLE_CLIENT_ID,iat:now,exp:now+3600,name:'Test',...identity}
    return Response.json({access_token:'fixture',token_type:'Bearer',expires_in:3600,id_token:part({alg:'RS256',kid:'x'})+'.'+part(claims)+'.AAAA'})
  }
  try{
    const start=await worker.fetch(new Request(ORIGIN+'/api/auth/sign-in/social',{method:'POST',headers,
      body:JSON.stringify({provider:'google',callbackURL:'/account',errorCallbackURL:'/login',oauth_query:query})}),settings)
    assert.equal(start.status,200)
    const state=new URL((await start.json()).url).searchParams.get('state')
    const done=await worker.fetch(new Request(ORIGIN+'/api/auth/callback/google?code=fixture&state='+encodeURIComponent(state),
      {headers:{accept:'text/html',cookie:merge(cookie,cookies(start)),...ip}}),settings)
    return {location:done.headers.get('location'),cookie:cookies(done)}
  }finally{globalThis.fetch=real}
}
