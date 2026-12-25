import {test} from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {createAuthClient} from '../packages/client/src/index.ts'
import {admit,inviteAccess,revokeInvite,setAccessModel,grantAccess} from '../src/admission.ts'
import {googleConfirmed} from '../src/accounts.ts'
import {network,throttle} from '../src/traffic.ts'
import worker from '../src/index.ts'
import {ORIGIN,env,fixture,googleSignIn} from './fixture.mjs'

const app='https://app.example.org'
const ago=ms=>new Date(Date.now()-ms).toISOString()

// An operator, a registered app and helpers to sign in through the SDK.
async function issuer(t,model='private'){
  const f=await fixture(t), {db,headers,endpoint,user}=f
  const settings={...env,DB:db,ADMIN_USER_ID:user.id}
  await db.prepare('UPDATE user SET emailVerified=1').run()
  const send=(url,init={})=>{
    const request=new Request(new URL(url,ORIGIN),init)
    request.headers.set('cf-connecting-ip','192.0.2.11')
    return worker.fetch(request,settings)
  }
  const operate=body=>send('/admin',{method:'POST',headers,body:new URLSearchParams(body)})
  const {client_id:client,client_secret}=await (await operate({action:'create',name:'Example',origin:app,model})).json()
  let token
  const sdk=createAuthClient({ISSUER:endpoint,APP_ORIGIN:app,CLIENT_ID:client,CLIENT_SECRET:client_secret,
    SESSION_SECRET:randomBytes(32).toString('base64url')},{fetch:async(url,init)=>{
    const response=await send(url,init)
    if(String(url).endsWith('/token')) token=(await response.clone().json()).access_token
    return response
  }})
  // Stops with an authorization code so tests can change access before the exchange.
  const authorize=async cookie=>{
    const login=await sdk.handle(new Request(app+'/auth/login')), own={...headers,cookie}
    let next=new URL((await send(login.headers.get('location'),{headers:own})).headers.get('location'),ORIGIN)
    if(next.pathname==='/consent'){
      const proof=(await (await send(next,{headers:own})).text()).match(/data-proof="([^"]+)"/)[1]
      const saved=await send(endpoint+'/oauth2/consent',{method:'POST',headers:{...own,'content-type':'application/json','X-Auth-Consent':proof},
        body:JSON.stringify({accept:true,oauth_query:next.search.slice(1)})})
      next=new URL((await saved.json()).url)
    }
    return ()=>sdk.handle(new Request(next,{headers:{cookie:login.headers.get('set-cookie').split(';')[0]}}))
  }
  const signIn=async cookie=>{
    token=undefined
    assert.equal((await (await authorize(cookie))()).status,303)
    return token
  }
  const userinfo=async value=>(await send(endpoint+'/oauth2/userinfo',{headers:{authorization:'Bearer '+value}})).status
  const introspect=async value=>(await (await send(endpoint+'/oauth2/introspect',{method:'POST',
    headers:{authorization:'Basic '+btoa(client+':'+client_secret)},body:new URLSearchParams({token:value})})).json()).active
  const current=async cookie=>(await (await send('/api/auth/get-session',{headers:{cookie}})).json())
  return {...f,settings,send,operate,client,authorize,signIn,userinfo,introspect,current}
}
const subject=(db,sub)=>db.prepare("SELECT u.* FROM user u JOIN account a ON a.userId=u.id WHERE a.accountId=?").bind(sub).first()
const admits=(db,client,u)=>admit(db,client,{...u,emailVerified:!!u.emailVerified})

test('a changed Google address replaces the stored one without changing the subject',async t=>{
  const {db}=await fixture(t), settings={...env,DB:db}
  await googleSignIn(settings,{sub:'S1',email:'Alice@corp.example',email_verified:true})
  const before=await subject(db,'S1')
  assert.equal(before.email,'alice@corp.example')
  await googleSignIn(settings,{sub:'S1',email:'alice@home.example',email_verified:true,name:'Alice'})
  const after=await subject(db,'S1')
  assert.deepEqual([after.id,after.email,after.emailVerified,after.name],[before.id,'alice@home.example',1,'Alice'])
  await setAccessModel(db,'app','invite')
  await inviteAccess(db,'app','alice@corp.example')
  assert.equal(await admits(db,'app',after),false)
  await googleSignIn(settings,{sub:'S1',email:'alice@home.example',email_verified:false})
  assert.equal((await subject(db,'S1')).emailVerified,0)
})

test('a reassigned address moves to its new holder and the former holder must return through Google',async t=>{
  const {db}=await fixture(t), settings={...env,DB:db}
  const old=await googleSignIn(settings,{sub:'S1',email:'role@corp.example',email_verified:true})
  const former=await subject(db,'S1')
  await setAccessModel(db,'app','invite')
  await inviteAccess(db,'app','role@corp.example')
  assert.equal((await googleSignIn(settings,{sub:'S2',email:'role@corp.example',email_verified:false})).location.startsWith('/account'),false)
  assert.equal((await subject(db,'S1')).email,'role@corp.example')

  assert.equal((await googleSignIn(settings,{sub:'S2',email:'role@corp.example',email_verified:true})).location,'/account')
  const holder=await subject(db,'S2'), released=await subject(db,'S1')
  assert.notEqual(holder.id,former.id)
  assert.deepEqual([released.id,released.email,released.emailVerified],[former.id,former.id+'@released.invalid',0])
  assert.equal(await googleConfirmed(db,former.id),false)
  const session=await worker.fetch(new Request(ORIGIN+'/api/auth/get-session',{headers:{cookie:old.cookie}}),settings)
  assert.equal(await session.json(),null)
  assert.equal(await admits(db,'app',released),false)
  assert.equal(await admits(db,'app',holder),true)
  assert.equal(await db.prepare("SELECT subject FROM audit WHERE event='email.released'").first('subject'),former.id)

  await googleSignIn(settings,{sub:'S1',email:'new@home.example',email_verified:true})
  const back=await subject(db,'S1')
  assert.deepEqual([back.id,back.email,back.emailVerified],[former.id,'new@home.example',1])
  assert.equal(await googleConfirmed(db,former.id),true)
})

test('blocking ends sessions and tokens and refuses every new sign-in until reversed',async t=>{
  const {db,settings,headers,send,user,operate,authorize,signIn,userinfo,current}=await issuer(t,'public')
  const identity={sub:'S1',email:'guest@example.org',email_verified:true}
  const {cookie}=await googleSignIn(settings,identity), guest=await subject(db,'S1')
  const token=await signIn(cookie), pending=await authorize(cookie)
  assert.equal(await userinfo(token),200)
  assert.equal((await operate({action:'block',target:user.id})).status,400)
  assert.equal((await operate({action:'block',target:guest.id})).status,303)
  const page=await (await send('/admin',{headers})).text()
  assert.match(page,/<em>Blocked<\/em>/)
  assert.match(page,/value="unblock"/)
  assert.equal(await current(cookie),null)
  assert.equal(await userinfo(token),401)
  assert.equal((await pending()).status,400)
  assert.equal(await db.prepare('SELECT count(*) n FROM oauthAccessToken').first('n'),0)
  assert.match((await googleSignIn(settings,identity)).location,/\/login\?error=ACCOUNT_BLOCKED/)
  assert.equal(await db.prepare('SELECT 1 FROM session WHERE userId=?').bind(guest.id).first(),null)
  await assert.rejects(()=>db.prepare("INSERT INTO session(id,userId,token,createdAt,updatedAt,expiresAt) VALUES('race',?,'race','','','2099-01-01T00:00:00.000Z')").bind(guest.id).run())
  assert.equal((await operate({action:'unblock',target:guest.id})).status,303)
  assert.equal((await googleSignIn(settings,identity)).location,'/account')
  const events=(await db.prepare("SELECT event FROM audit WHERE event LIKE 'account.%' ORDER BY id").all()).results.map(r=>r.event)
  assert.deepEqual(events,['account.blocked','account.unblocked'])
})

test('the operator can remove another account\'s passkeys',async t=>{
  const {db,settings,operate}=await issuer(t)
  await googleSignIn(settings,{sub:'S1',email:'guest@example.org',email_verified:true})
  const guest=await subject(db,'S1')
  await db.prepare("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES('key','x',?,'c',1,'singleDevice',0)").bind(guest.id).run()
  assert.equal((await operate({action:'passkeys',target:guest.id})).status,303)
  for(const table of ['passkey','session'])
    assert.equal(await db.prepare('SELECT 1 FROM '+table+' WHERE userId=?').bind(guest.id).first(),null)
})

test('operator changes need a recent sign-in and activity never extends a session',async t=>{
  const {db,headers,send,operate,client,user}=await issuer(t)
  const age=ms=>db.prepare('UPDATE session SET createdAt=?,updatedAt=?').bind(ago(ms),ago(ms)).run()
  await age(14*60000)
  assert.doesNotMatch(await (await send('/admin',{headers})).text(),/Viewing only/)
  assert.equal((await operate({action:'grant',client,target:user.id})).status,303)
  await age(16*60000)
  const page=await send('/admin',{headers})
  assert.equal(page.status,200)
  assert.match(await page.text(),/Viewing only/)
  for(const body of [{action:'create',name:'Other',origin:'https://other.example',model:'public'},{action:'lookup',target:user.email},
    {action:'mode',client,target:'public'},{action:'revoke',client,target:user.id}])
    assert.equal((await operate(body)).status,403,body.action)
  assert.equal(await db.prepare('SELECT count(*) n FROM oauthClient').first('n'),1)
  assert.equal(await db.prepare('SELECT model FROM app_access_models').first('model'),'private')
  assert.ok(await db.prepare('SELECT 1 FROM app_subject_grants').first())

  await age(5*86400000)
  const expiry=new Date(Date.now()+2*86400000).toISOString()
  await db.prepare('UPDATE session SET expiresAt=?').bind(expiry).run()
  assert.equal((await send('/api/auth/get-session',{headers})).status,200)
  assert.equal(await db.prepare('SELECT expiresAt FROM session').first('expiresAt'),expiry)
})

test('withdrawing access ends tokens that were already issued',async t=>{
  const {db,headers:{cookie},user,operate,client,signIn,userinfo,introspect}=await issuer(t)
  const grant=()=>grantAccess(db,client,user.id)
  const withdrawals={
    revoke:[grant,()=>operate({action:'revoke',client,target:user.id})],
    sessions:[grant,async()=>{ // The dashboard refuses the operator's own account, so use the shared function.
      const {endSessions}=await import('../src/accounts.ts')
      const saved=await db.prepare('SELECT * FROM session').first()
      await endSessions(db,user.id)
      const keys=Object.keys(saved)
      await db.prepare(`INSERT INTO session(${keys}) VALUES(${keys.map(()=>'?')})`).bind(...Object.values(saved)).run()
    }],
    mode:[()=>setAccessModel(db,client,'public'),()=>operate({action:'mode',client,target:'private'})],
    uninvite:[async()=>{await setAccessModel(db,client,'invite');await db.prepare('DELETE FROM app_subject_grants').run();await inviteAccess(db,client,user.email)},
      ()=>revokeInvite(db,client,user.email)]
  }
  for(const [name,[allow,withdraw]] of Object.entries(withdrawals)){
    await allow()
    const token=await signIn(cookie)
    assert.equal(await userinfo(token),200,name)
    assert.equal(await introspect(token),true,name)
    await withdraw()
    assert.equal(await userinfo(token),401,name)
    assert.equal(await introspect(token),false,name)
  }
  // Withdrawing an invitation does not cut off someone who also holds a grant.
  await inviteAccess(db,client,user.email)
  await grant()
  const token=await signIn(cookie)
  await revokeInvite(db,client,user.email)
  assert.equal(await userinfo(token),200)
})

test('one network shares a limit and cannot fill the audit log',async t=>{
  const {db}=await fixture(t)
  const from=ip=>new Request(ORIGIN+'/api/auth/oauth2/token',{headers:ip?{'cf-connecting-ip':ip}:{}})
  for(const [ip,expected] of [['192.0.2.1','192.0.2.1'],['::ffff:192.0.2.1','192.0.2.1'],['2001:db8::1','2001:db8:0:0::/64'],
    ['2001:DB8:0:0:ffff:1:2:3','2001:db8:0:0::/64'],['2001:db8:0:1::','2001:db8:0:1::/64'],['1::2:3:4:5:6:7','1:0:2:3::/64'],['::1','0:0:0:0::/64'],['','unknown']])
    assert.equal(network(from(ip)),expected,ip)
  const limiter=limit=>{
    const seen=new Map()
    return {limit:async({key})=>{seen.set(key,(seen.get(key)??0)+1);return {success:seen.get(key)<=limit}}}
  }
  const PROTOCOL=limiter(3), results=[]
  for(let i=1;i<=6;i++) results.push(await throttle(from('2001:db8:1:1::'+i),{PROTOCOL}))
  assert.deepEqual(results,[false,false,false,true,true,true])
  assert.equal(await throttle(from('2001:db8:1:2::1'),{PROTOCOL}),false)

  const settings={...env,DB:db,AUDIT_LIMIT:limiter(2)}
  const rows=()=>db.prepare("SELECT count(*) n FROM audit WHERE event='exchange.failed'").first('n')
  const post=ip=>worker.fetch(new Request(ORIGIN+'/api/auth/oauth2/token',{method:'POST',body:'x',headers:{'cf-connecting-ip':ip}}),settings)
  for(let i=1;i<=10;i++) await post('2001:db8:1:1::'+i)
  assert.equal(await rows(),2)
  await post('192.0.2.77')
  assert.equal(await rows(),3)
})

test('every issuer response asks browsers to stay on HTTPS',async()=>{
  for(const path of ['/','/login','/missing','/admin'])
    assert.equal((await worker.fetch(new Request(ORIGIN+path),env)).headers.get('strict-transport-security'),'max-age=31536000',path)
})

test('a refused account sees who is signed in and another account can finish the same request',async t=>{
  const {db,send,operate,client,headers,endpoint}=await issuer(t,'invite'), settings={...env,DB:db}
  await db.prepare('UPDATE oauthClient SET name=? WHERE clientId=?').bind('Example <b>',client).run()
  const first=await googleSignIn(settings,{sub:'S1',email:'personal@example.com',email_verified:true})
  const sdk=createAuthClient({ISSUER:endpoint,APP_ORIGIN:app,CLIENT_ID:client,CLIENT_SECRET:'unused',SESSION_SECRET:randomBytes(32).toString('base64url')},{fetch:send})
  const login=await sdk.handle(new Request(app+'/auth/login'))
  const as=cookie=>({headers:{...headers,cookie,accept:'text/html'}})
  const request=new URL((await send(login.headers.get('location'),as(first.cookie))).headers.get('location'),ORIGIN)
  assert.equal(request.pathname,'/consent')
  const refused=await send(request,as(first.cookie)), body=await refused.text()
  assert.equal(refused.status,403)
  assert.equal(refused.headers.has('x-auth-refused'),false)
  assert.equal(refused.headers.get('cache-control'),'no-store')
  assert.match(body,/<h1>Access denied<\/h1>/)
  assert.match(body,/personal@example\.com/)
  assert.ok(body.includes('Example &lt;b&gt;')&&!body.includes('Example <b>'))
  assert.doesNotMatch(body,/data-proof/)
  assert.equal(await db.prepare('SELECT event FROM audit WHERE status=403 ORDER BY id DESC').first('event'),'consent.view.blocked')

  const link=new URL(body.match(/href="(\/login\?[^"]+)"/)[1].replaceAll('&amp;','&'),ORIGIN)
  await operate({action:'invite',target:'work@example.com',client})
  const second=await googleSignIn(settings,{sub:'S2',email:'work@example.com',email_verified:true},{query:link.search.slice(1),cookie:first.cookie})
  const resumed=new URL(second.location,ORIGIN)
  assert.equal(resumed.pathname,'/consent')
  assert.equal(resumed.searchParams.get('state'),request.searchParams.get('state'))
  const approval=await send(resumed,as(second.cookie)), shown=await approval.text()
  assert.equal(approval.status,200)
  assert.ok(shown.includes('work@example.com')&&!shown.includes('personal@example.com'))
  const saved=await send(endpoint+'/oauth2/consent',{method:'POST',headers:{...headers,cookie:second.cookie,'content-type':'application/json',
    'X-Auth-Consent':shown.match(/data-proof="([^"]+)"/)[1]},body:JSON.stringify({accept:true,oauth_query:resumed.search.slice(1)})})
  const callback=new URL((await saved.json()).url)
  assert.equal(callback.origin,app)
  assert.ok(callback.searchParams.get('code'))
  assert.equal(callback.searchParams.get('state'),request.searchParams.get('state'))

  // The switch grants nothing by itself, and approval works on a reload of the refused page.
  assert.equal((await send(request,as(first.cookie))).status,403)
  await db.prepare("UPDATE app_access_models SET model='request' WHERE client_id=?").bind(client).run()
  const pending=await send(request,as(first.cookie))
  assert.equal(pending.status,403)
  assert.match(await pending.text(),/<h1>Access pending<\/h1>/)
  await grantAccess(db,client,(await subject(db,'S1')).id)
  assert.equal((await send(request,as(first.cookie))).status,200)
})
