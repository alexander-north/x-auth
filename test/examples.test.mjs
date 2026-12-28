import test from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {identity,timeLeft} from '../examples/page.ts'
import appA from '../examples/app-a/src/index.ts'
import appB from '../examples/app-b/src/index.ts'
import live from '../examples/live/app.ts'
import {createCookieCodec,sessionCookie} from '../packages/client/src/cookies.ts'

const ISSUER='https://auth.example.org/api/auth', APP_ORIGIN='https://app.example.org'
const env={ISSUER,APP_ORIGIN,OTHER_ORIGIN:'https://other.example.net',CLIENT_ID:'fixture',CLIENT_SECRET:'fixture',
  SESSION_SECRET:randomBytes(32).toString('base64url')}
async function signedIn(maxAge,sub='subject'){
  const session={issuer:ISSUER,sub,name:'<img src=x>',email:'jamie@example.test',expiresAt:Math.floor(Date.now()/1000)+maxAge}
  const value=await createCookieCodec(env.SESSION_SECRET,[APP_ORIGIN,ISSUER,env.CLIENT_ID]).seal(sessionCookie,session)
  return new Request(APP_ORIGIN+'/',{headers:{cookie:sessionCookie+'='+value}})
}

test('example pages escape identity claims and describe the remaining session',()=>{
  assert.doesNotMatch(identity({name:'<b>"x"</b>',email:'a&b@example.test',sub:'s'}),/<b>"|a&b/)
  assert.match(identity({sub:'only-subject'}),/only-subject/)
  assert.equal(timeLeft(1000+30*60,1000),'30 minutes')
  assert.equal(timeLeft(1000+1,1000),'1 minute')
  assert.equal(timeLeft(1000+8*3600,1000),'about 8 hours')
})

test('example app shows its own session, a logout form and a styled missing page',async()=>{
  const signedOut=await (await appA.fetch(new Request(APP_ORIGIN+'/'),env)).text()
  assert.match(signedOut,/Signed out/)
  assert.match(signedOut,/href="\/auth\/login"/)
  const home=await (await appA.fetch(await signedIn(8*3600),env)).text()
  assert.match(home,/You’re signed in to App A/)
  assert.match(home,/method="post" action="\/auth\/logout"/)
  assert.match(home,/&lt;img src=x&gt;/)
  assert.doesNotMatch(home,/<img/)
  const missing=await appA.fetch(new Request(APP_ORIGIN+'/missing'),env)
  assert.equal(missing.status,404)
  assert.match(missing.headers.get('content-type'),/text\/html/)
})

test('live demo app hides an identity whose account check fails',async()=>{
  const visit=async valid=>(await live.fetch(await signedIn(1800),{...env,APP:'analytics',
    REQUESTS:{limit:async()=>({success:true})},SESSIONS:{valid:async()=>valid}})).text()
  assert.match(await visit(true),/jamie@example\.test/)
  const rejected=await visit(false)
  assert.match(rejected,/Signed out/)
  assert.doesNotMatch(rejected,/jamie@example\.test/)
})

test('example websites reject delegated demo sessions before displaying or looking up the account',async()=>{
  const request=await signedIn(1800,'reviewer_'+'a'.repeat(32))
  for(const app of [appA,appB]){
    const me=await app.fetch(new Request(APP_ORIGIN+'/me',{headers:request.headers}),env)
    assert.equal(me.status,401)
    const home=await (await app.fetch(request,env)).text()
    assert.match(home,/Signed out/)
    assert.doesNotMatch(home,/jamie@example\.test/)
  }
  let checks=0
  for(const APP of ['workspace','analytics']){
    const home=await (await live.fetch(request,{...env,APP,REQUESTS:{limit:async()=>({success:true})},
      SESSIONS:{valid:async()=>{checks++;return true}}})).text()
    assert.match(home,/Signed out/)
    assert.doesNotMatch(home,/jamie@example\.test/)
  }
  assert.equal(checks,0)
})
