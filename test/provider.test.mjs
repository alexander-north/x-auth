import {test} from 'node:test'
import assert from 'node:assert/strict'
import {Miniflare} from 'miniflare'
import {readFileSync} from 'node:fs'
import {createAuthClient} from '../packages/client/src/index.ts'
import {admit,setAccessModel,revokeAccess,listPendingRequests} from '../src/admission.ts'
import {betterAuth} from 'better-auth'
import {createAuth} from '../src/auth.ts'
import {createHash,randomBytes} from 'node:crypto'
import worker from '../src/index.ts'
import demo from '../examples/app-a/src/index.ts'

const ORIGIN='https://auth.example.com'
const env={ORIGIN,SUPPORT_EMAIL:'support@example.com',GOOGLE_CLIENT_ID:'example',GOOGLE_CLIENT_SECRET:'example',BETTER_AUTH_SECRET:randomBytes(48).toString('hex')}
test('worker denies unregistered surfaces and rejects unexpected hosts', async()=>{
  const request=(url)=>worker.fetch(new Request(url),{...env,DB:{}})
  assert.equal((await request(ORIGIN+'/api/auth/oauth2/register')).status,404)
  assert.equal((await request(ORIGIN+'/api/auth/token')).status,404)
  assert.equal((await request('https://example.org/')).status,403)
  const page=await request(ORIGIN+'/login')
  assert.match(await page.text(),/Google/)
  assert.equal(page.headers.get('cache-control'),'no-store')
})
test('demo callback failures offer a safe return without leaking parameters or ending a prior session',async()=>{
  const app='https://app.example.org'
  const response=await demo.fetch(new Request(app+'/auth/callback?error=access_denied&error_description=untrusted&state=private-state'),{
    ISSUER:ORIGIN+'/api/auth',APP_ORIGIN:app,CLIENT_ID:'fixture',CLIENT_SECRET:'fixture',
    SESSION_SECRET:randomBytes(32).toString('base64url')
  })
  assert.equal(response.status,400)
  assert.equal(response.headers.get('cache-control'),'no-store')
  assert.equal(response.headers.get('referrer-policy'),'no-referrer')
  assert.match(response.headers.get('set-cookie'),/^__Host-x-auth-transaction=;.*Max-Age=0/)
  assert.doesNotMatch(response.headers.get('set-cookie'),/__Host-x-auth-session/)
  const body=await response.text()
  assert.match(body,/href="\/">Return to App A/)
  assert.doesNotMatch(body,/untrusted|private-state/)
})

test('brand and privacy information is publicly accessible without initiating sign-in',async()=>{
  const read=async path=>{
    const response=await worker.fetch(new Request(ORIGIN+path),env)
    assert.equal(response.status,200)
    assert.equal(response.headers.has('set-cookie'),false)
    return response.text()
  }
  const home=await read('/')
  assert.match(home,/XAuth/)
  assert.match(home,/href="\/privacy"/)
  assert.match(home,/href="\/terms"/)
  const privacy=await read('/privacy')
  assert.match(privacy,/Google account identifier/)
  assert.match(privacy,/What connected apps receive/)
  assert.ok(privacy.includes("mailto:support@example.com"))
  const invalid=await worker.fetch(new Request(ORIGIN+'/privacy'),{...env,SUPPORT_EMAIL:'unsafe"@example.com'})
  assert.doesNotMatch(await invalid.text(),/mailto:|unsafe"/)
  assert.match(await read('/terms'),/Terms/)
})

async function fixture(t){
  const mf=new Miniflare({cf:false,workers:[{config:{
    name:'issuer',compatibilityDate:'2026-04-01',
    manifest:{mainModule:'fixture.mjs',modules:{'fixture.mjs':{type:'esm',contents:'export default {}'}}},
    env:{DB:{type:'d1',id:'DB'}}
  }}]})
  t.after(()=>mf.dispose())
  const db=await mf.getD1Database('DB')
  for(const file of ['0001_identity','0002_admission','0003_passkeys','0004_operations']){
    const sql=readFileSync(new URL('../migrations/'+file+'.sql',import.meta.url),'utf8')
    await db.batch(sql.split(file==='0004_operations'?/;\r?\n(?=CREATE |DROP |INSERT |$)/:';').filter(stmt=>stmt.trim()).map(stmt=>db.prepare(stmt)))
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

for(const requestedScope of ['openid email profile','openid']){
test('provider issues and exchanges a PKCE code once for '+requestedScope,async t=>{
  const {auth,db,headers,endpoint}=await fixture(t)
  const callback='https://app.example.org/auth/callback'
  const client=await auth.api.adminCreateOAuthClient({headers:new Headers(headers),body:{
    client_name:'Test application',redirect_uris:[callback],scope:'openid email profile',
    token_endpoint_auth_method:'client_secret_basic',grant_types:['authorization_code'],response_types:['code'],subject_type:'public'
  }})
  await setAccessModel(db,client.client_id,'public')
  const provider=createAuth(env,db)
  const op={handler(request){
    request.headers.set('cf-connecting-ip','192.0.2.10')
    return provider.handler(request)
  }}
  const discovery=await (await op.handler(new Request(endpoint+'/.well-known/openid-configuration'))).json()
  assert.equal(discovery.issuer,endpoint)
  const verifier=randomBytes(32).toString('base64url')
  const params=new URLSearchParams({client_id:client.client_id,redirect_uri:callback,response_type:'code',
    scope:requestedScope,state:crypto.randomUUID(),nonce:crypto.randomUUID(),
    code_challenge_method:'S256',code_challenge:createHash('sha256').update(verifier).digest('base64url')})
  const start=await op.handler(new Request(discovery.authorization_endpoint+'?'+params,{headers}))
  assert.ok(start.headers.get('location'),'authorization redirect '+start.status)
  const location=new URL(start.headers.get('location'),ORIGIN)
  assert.equal(location.pathname,'/consent')
  const consent=await op.handler(new Request(endpoint+'/oauth2/consent',{method:'POST',headers:{...headers,'content-type':'application/json'},body:JSON.stringify({accept:true,oauth_query:location.search.slice(1)})}))
  assert.equal(consent.status,200)
  const result=new URL((await consent.json()).url)
  assert.equal(result.origin,'https://app.example.org')
  assert.equal(result.searchParams.get('state'),params.get('state'))
  const redeem=()=>op.handler(new Request(discovery.token_endpoint,{method:'POST',
    headers:{authorization:'Basic '+btoa(client.client_id+':'+client.client_secret)},
    body:new URLSearchParams({grant_type:'authorization_code',code:result.searchParams.get('code'),redirect_uri:callback,code_verifier:verifier})}))
  const tokens=await redeem()
  assert.equal(tokens.status,200)
  const claims=JSON.parse(Buffer.from((await tokens.json()).id_token.split('.')[1],'base64url'))
  assert.equal(claims.aud,client.client_id)
  assert.equal(claims.iss,endpoint)
  assert.equal(claims.nonce,params.get('nonce'))
  if(requestedScope==='openid'){
    for(const field of ['email','email_verified','name','picture']) assert.ok(!(field in claims),field)
  }else assert.equal(claims.email,'fixture@example.com')
  assert.equal((await redeem()).ok,false)
})
}

test('Worker and SDK enforce operator registration, signed consent and admission at exchange',async t=>{
  const {db,headers,endpoint,user}=await fixture(t)
  const settings={...env,DB:db}
  const send=(url,init)=>{
    const request=new Request(url,init)
    request.headers.set('cf-connecting-ip','192.0.2.11')
    return worker.fetch(request,settings)
  }
  const app='https://app.example.org'
  const register=(origin=ORIGIN,appOrigin=app,model='private',basePath='/auth')=>send(ORIGIN+'/admin',{method:'POST',headers:{...headers,origin},
    body:new URLSearchParams({action:'create',name:'Example app',origin:appOrigin,model,basePath})})
  assert.equal((await register()).status,403)
  settings.ADMIN_USER_ID=user.id
  assert.equal((await register()).status,403)
  await db.prepare('UPDATE user SET emailVerified=1 WHERE id=?').bind(user.id).run()
  // no-referrer on an HTML form can turn a same-origin POST's Origin into null.
  const adminPage=await send(ORIGIN+'/admin',{headers})
  assert.equal(adminPage.status,200)
  assert.match(await adminPage.text(),/Public apps accept every signed-in user/)
  assert.equal(adminPage.headers.get('referrer-policy'),'same-origin')
  assert.equal((await register('null')).status,403)
  assert.equal((await register(app)).status,403)
  assert.equal(await db.prepare('SELECT count(*) AS n FROM oauthClient').first('n'),0)
  const operate=(action,target,client)=>send(ORIGIN+'/admin',{method:'POST',headers,
    body:new URLSearchParams({action,target,client})})
  const lookup=await operate('lookup',user.email.toUpperCase(),'')
  assert.equal((await lookup.json()).id,user.id)
  assert.equal((await register(ORIGIN,app,'private','/extra')).status,400)
  const registration=await register()
  assert.equal(registration.status,200)
  const {client_id,client_secret}=await registration.json()
  assert.equal((await operate('grant','unknown',client_id)).status,400)
  assert.equal((await operate('invite','invalid',client_id)).status,400)
  let denial
  const clientFor=(app,client_id,client_secret,basePath)=>createAuthClient({
    ISSUER:endpoint,APP_ORIGIN:app,CLIENT_ID:client_id,CLIENT_SECRET:client_secret,
    SESSION_SECRET:randomBytes(32).toString('base64url')
  },{basePath,fetch:async(url,init)=>{
    const response=await send(url,init)
    if(String(url).endsWith('/token') && !response.ok) denial=await response.clone().json()
    return response
  }})
  const sdk=clientFor(app,client_id,client_secret)
  const start=async(client=sdk,origin=app,query='')=>{
    const login=await client.handle(new Request(origin+client.paths.login+query))
    assert.equal(login.status,303)
    const cookie=login.headers.get('set-cookie').split(';')[0]
    const redirect=await send(login.headers.get('location'),{headers})
    assert.equal(redirect.status,302)
    const url=new URL(redirect.headers.get('location'),ORIGIN)
    return {url,finish:callback=>client.handle(new Request(callback,{headers:{cookie}}))}
  }
  const {url,finish}=await start()
  assert.equal(url.pathname,'/consent')
  const page=(location)=>send(location,{headers})
  assert.equal((await page(url)).headers.get('location'),ORIGIN+'/access?status=denied')
  assert.equal((await operate('grant',user.id,client_id)).status,303)
  const modified=new URL(url)
  modified.searchParams.set('redirect_uri','https://other.example.org/auth/callback')
  assert.equal((await page(modified)).status,403)
  const valid=await page(url)
  assert.equal(valid.status,200)
  const display=await valid.text()
  assert.match(display,/Example app/)
  assert.ok(display.includes(user.email))
  t.mock.timers.enable({apis:['Date'],now:Number(url.searchParams.get('exp'))*1000+1000})
  try { assert.equal((await page(url)).status,403) }
  finally { t.mock.timers.reset() }
  const proofFrom=html=>html.match(/data-proof="([^"]+)"/)[1]
  const submit=(location,accept,proof,cookie=headers.cookie)=>send(endpoint+'/oauth2/consent',{
    method:'POST',headers:{...headers,cookie,'content-type':'application/json','X-Auth-Consent':proof},
    body:JSON.stringify({accept,oauth_query:location.search.slice(1)})})
  const choose=async(location,accept)=>submit(location,accept,proofFrom(await (await page(location)).text()))
  const decline=await start()
  assert.equal((await submit(decline.url,true,proofFrom(display))).status,403)
  assert.equal((await submit(url,true,proofFrom(display),'')).status,403)
  assert.equal((await submit(url,true,'')).status,403)
  const otherLogin=await betterAuth({...createAuth(env,db).options,emailAndPassword:{enabled:true}}).api.signUpEmail({
    body:{email:'second@example.com',password:randomBytes(20).toString('hex'),name:'Second'},asResponse:true})
  assert.equal(otherLogin.status,200)
  const newCookie=otherLogin.headers.getSetCookie().map(v=>v.split(';')[0]).join('; ')
  assert.equal((await submit(url,true,proofFrom(display),newCookie)).status,403)
  assert.equal(await db.prepare('SELECT count(*) AS n FROM oauthConsent').first('n'),0)
  const declined=new URL((await (await choose(decline.url,false)).json()).url)
  assert.equal(declined.searchParams.get('error'),'access_denied')
  assert.equal((await decline.finish(declined)).status,400)
  const crossOrigin=await send(endpoint+'/oauth2/consent',{method:'POST',headers:{...headers,origin:app,'content-type':'application/json'},
    body:JSON.stringify({accept:true,oauth_query:url.search.slice(1)})})
  assert.equal(crossOrigin.status,403)
  const consent=await choose(url,true)
  assert.equal(consent.status,200)
  const success=await finish((await consent.json()).url)
  assert.equal(success.status,303)
  const cookie=success.headers.getSetCookie().map(value=>value.split(';')[0]).join('; ')
  const session=()=>sdk.getSession(new Request(app,{headers:{cookie}}))
  assert.equal((await session()).sub,user.id)
  const fresh=await start(sdk,app,'?prompt=login')
  assert.equal(fresh.url.pathname,'/login')
  assert.equal(fresh.url.searchParams.get('prompt'),'login')
  const google=await send(endpoint+'/sign-in/social',{method:'POST',headers:{...headers,'content-type':'application/json'},
    body:JSON.stringify({provider:'google',callbackURL:'/account',errorCallbackURL:'/login',oauth_query:fresh.url.search.slice(1)})})
  assert.equal(google.status,200)
  const provider=new URL((await google.json()).url)
  assert.equal(provider.origin,'https://accounts.google.com')
  assert.equal(provider.searchParams.get('prompt'),'select_account')
  assert.equal(provider.searchParams.get('redirect_uri'),endpoint+'/callback/google')
  assert.equal(provider.searchParams.has('include_granted_scopes'),false)
  assert.deepEqual(provider.searchParams.get('scope').split(' ').sort(),['email','openid','profile'])

  // Another domain reuses the same issuer session but needs its own
  // invitation, consent, credentials and local session.
  const other='https://demo.example.net'
  const second=await (await register(ORIGIN,other,'invite','/api/xauth')).json()
  const sdkB=clientFor(other,second.client_id,second.client_secret,'/api/xauth')
  const listing=await (await send(ORIGIN+'/admin',{headers})).text()
  assert.ok(listing.includes(other+'/api/xauth/callback'))
  assert.ok(!listing.includes(second.client_secret))
  assert.equal(await sdkB.getSession(new Request(other,{headers:{cookie}})),undefined)
  const flowB=await start(sdkB,other)
  assert.equal(flowB.url.pathname,'/consent')
  assert.equal((await page(flowB.url)).headers.get('location'),ORIGIN+'/access?status=denied')
  assert.equal((await operate('invite',user.email,second.client_id)).status,303)
  assert.equal((await page(flowB.url)).status,200)
  const approvedB=await choose(flowB.url,true)
  const resultB=await flowB.finish((await approvedB.json()).url)
  assert.equal(resultB.status,303)
  const cookieB=resultB.headers.getSetCookie().map(v=>v.split(';')[0]).join('; ')
  const sessionB=()=>sdkB.getSession(new Request(other,{headers:{cookie:cookieB}}))
  assert.equal((await sessionB()).sub,user.id)

  const count=()=>db.prepare('SELECT count(*) AS n FROM oauthAccessToken').first('n')
  const before=await count()
  assert.equal(before,2)
  for(const mode of ['private','request']){
    await setAccessModel(db,client_id,mode)
    const cached=await start()
    assert.equal(cached.url.origin,app)
    assert.ok(cached.url.searchParams.has('code'))
    if(mode==='private') await revokeAccess(db,client_id,user.id)
    denial=undefined
    const rejected=await cached.finish(cached.url)
    assert.equal(rejected.status,400)
    assert.doesNotMatch(rejected.headers.get('set-cookie'),/__Host-x-auth-session/)
    assert.equal(denial.error,'invalid_grant')
    assert.ok(!('id_token' in denial || 'access_token' in denial || 'refresh_token' in denial))
    assert.equal(await count(),before)
  }
  assert.deepEqual((await listPendingRequests(db,client_id)).map(row=>row.subject),[user.id])
  assert.equal((await session()).sub,user.id)
  assert.equal((await sessionB()).sub,user.id)
  // Operator approval should clear the request and allow a new exchange.
  assert.equal((await operate('grant',user.id,client_id)).status,303)
  assert.deepEqual(await listPendingRequests(db,client_id),[])
  const approved=await start()
  assert.equal((await approved.finish(approved.url)).status,303)
  assert.equal((await operate('revoke',user.id,client_id)).status,303)
  assert.equal((await operate('mode','public',client_id)).status,303)
  const publicFlow=await start()
  assert.equal((await publicFlow.finish(publicFlow.url)).status,303)
  assert.equal(await count(),before+2)
  const logout=await send(endpoint+'/sign-out',{method:'POST',headers:{...headers,'content-type':'application/json'},body:'{}'})
  assert.equal(logout.status,200)
  assert.equal((await (await send(endpoint+'/get-session',{headers})).json()),null)
  assert.equal((await session()).sub,user.id)
})

test('Google sign-in accepts only issuer UI fields and same-origin POSTs',async t=>{
  const {db}=await fixture(t)
  const send=(overrides,origin=ORIGIN)=>worker.fetch(new Request(ORIGIN+'/api/auth/sign-in/social',{
    method:'POST',headers:{origin,'content-type':'application/json'},
    body:JSON.stringify({provider:'google',callbackURL:'/account',errorCallbackURL:'/login',...overrides})
  }),{...env,DB:db})
  for(const fields of [{scopes:['unsupported-scope']},{idToken:{}},{additionalParams:{}},{callbackURL:'/admin'},
    {provider:'other'},{oauth_query:[]},{additionalData:{}}]){
    assert.equal((await send(fields)).status,400)
  }
  assert.equal((await send({},'https://app.example.org')).status,403)
  assert.equal((await send({},'null')).status,403)
  assert.equal(await db.prepare("SELECT count(*) n FROM audit WHERE event='google.start.failed'").first('n'),9)
})

test('Google account bindings persist without upstream tokens on create and update',async t=>{
  const {db,user,auth}=await fixture(t)
  const {internalAdapter}=await auth.$context
  const tokens={accessToken:'fixture-access',idToken:'fixture-id',refreshToken:'fixture-refresh',
    accessTokenExpiresAt:new Date(),refreshTokenExpiresAt:new Date()}
  const record=await internalAdapter.createAccount({userId:user.id,providerId:'google',accountId:'fixture-subject',...tokens})
  const check=async()=>{
    const saved=await db.prepare('SELECT * FROM account WHERE id=?').bind(record.id).first()
    assert.equal(saved.accountId,'fixture-subject')
    assert.equal(saved.userId,user.id)
    for(const key of Object.keys(tokens)) assert.equal(saved[key],null)
  }
  await check()
  await internalAdapter.updateAccount(record.id,{providerId:'google',...tokens})
  await check()
})
import {generateKeyPairSync,sign} from 'node:crypto'
import {maintain} from '../ops/maintenance.ts'
import {inspect} from '../ops/recover.mjs'

async function googleFixture(t){
  const f=await fixture(t)
  const {db,user,headers}=f
  await db.batch([db.prepare("UPDATE user SET emailVerified=1"),db.prepare("UPDATE account SET providerId='google', password=NULL")])
  const settings={...env,ADMIN_USER_ID:'operator',DB:db}
  const send=(path,body,extra={},conf=settings)=>worker.fetch(new Request(ORIGIN+path,{
    headers:{...headers,'X-XAuth':'1','Content-Type':'application/json',...extra},
    ...(body?{method:'POST',body:JSON.stringify(body)}:{})
  }),conf)
  const info=await (await send('/account/security')).json()
  assert.ok(info.proof)
  return {...f,send,settings,proof:{'X-Account-Proof':info.proof}}
}

test('verified Google identity can register, use and remove a user-verified passkey',async t=>{
  const {db,send,headers,proof,user,auth}=await googleFixture(t)
  const base='/api/auth/passkey/'
  const get=async (path,cookie=headers.cookie)=>{
    const res=await send(base+'generate-'+path+'-options',null,{cookie})
    assert.equal(res.status,200)
    return {options:await res.json(),cookie:[cookie,...res.headers.getSetCookie().map(v=>v.split(';')[0])].join('; ')}
  }
  const reg=await get('register')
  assert.equal(reg.options.authenticatorSelection.userVerification,'required')
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
  const {x,y}=publicKey.export({format:'jwk'})
  const hex=s=>Buffer.from(s,'hex'), b64=b=>b.toString('base64url')
  const hash=s=>createHash('sha256').update(s).digest()
  const rp=hash(new URL(ORIGIN).hostname),id=randomBytes(32)
  const common={id:b64(id),rawId:b64(id),type:'public-key'}
  const cose=Buffer.concat([hex('a5010203262001215820'),Buffer.from(x,'base64url'),hex('225820'),Buffer.from(y,'base64url')])
  const authData=Buffer.concat([rp,hex('4500000000'),Buffer.alloc(16),hex('0020'),id,cose])
  const att=Buffer.concat([hex('a363666d74646e6f6e656761747453746d74a068617574684461746158'),Buffer.from([authData.length]),authData])
  const clientData=(type,{options})=>Buffer.from(JSON.stringify({type:'webauthn.'+type,challenge:options.challenge,origin:ORIGIN}))
  const registration={response:{...common,response:{clientDataJSON:b64(clientData('create',reg)),attestationObject:b64(att),transports:['internal']}}}
  const register=()=>send(base+'verify-registration',registration,{...proof,cookie:reg.cookie})
  assert.equal((await send(base+'verify-registration',registration,{cookie:reg.cookie})).status,403)
  const created=await register()
  assert.equal(created.status,200,await created.clone().text())
  assert.ok((await register()).status>=400)
  const key=await db.prepare('SELECT id,userId FROM passkey').first()
  assert.equal(key.userId,user.id)
  async function login(flags,count='00000001'){
    const challenge=await get('authenticate','')
    assert.equal(challenge.options.userVerification,'required')
    const data=clientData('get',challenge), authenticator=Buffer.concat([rp,hex(flags+count)])
    const signature=sign('sha256',Buffer.concat([authenticator,hash(data)]),privateKey)
    const response={...common,response:{clientDataJSON:b64(data),authenticatorData:b64(authenticator),signature:b64(signature)}}
    return oauth_query=>send(base+'verify-authentication',{response,oauth_query},{cookie:challenge.cookie})
  }
  assert.ok((await (await login('01'))()).status>=400)
  const verify=await login('05'),signedIn=await verify()
  assert.equal(signedIn.status,200,await signedIn.clone().text())
  assert.match(signedIn.headers.get('set-cookie'),/session_token/)
  assert.deepEqual(await signedIn.json(),{ok:true})
  assert.ok((await verify()).status>=400)
  const callback='https://app.example.org/auth/callback'
  const client=await auth.api.adminCreateOAuthClient({headers:new Headers(headers),body:{
    client_name:'Passkey test',redirect_uris:[callback],scope:'openid email profile',
    token_endpoint_auth_method:'client_secret_basic',grant_types:['authorization_code'],response_types:['code'],subject_type:'public'
  }})
  await setAccessModel(db,client.client_id,'public')
  const query=new URLSearchParams({client_id:client.client_id,redirect_uri:callback,response_type:'code',
    scope:'openid',state:crypto.randomUUID(),nonce:crypto.randomUUID(),code_challenge_method:'S256',
    code_challenge:randomBytes(32).toString('base64url')})
  const begin=async()=>{
    const res=await send('/api/auth/oauth2/authorize?'+query,null,{cookie:''})
    const next=new URL(res.headers.get('location'),ORIGIN)
    assert.equal(next.pathname,'/login')
    return next.search.slice(1)
  }
  const start=await begin()
  query.set('prompt','login')
  const second=await login('05','00000002')
  assert.equal((await second(await begin())).status,403)
  const complete=await second(start)
  const returned=await complete.json()
  assert.equal(returned.redirect,true,JSON.stringify(Object.keys(returned)))
  assert.equal(new URL(returned.url,ORIGIN).pathname,'/consent')
  assert.equal('session' in returned,false)
  assert.match(complete.headers.get('set-cookie'),/session_token/)
  for(const path of ['get-session','list-sessions']){
    const res=await send('/api/auth/'+path)
    assert.equal(res.status,200)
    assert.doesNotMatch(await res.text(),/token|ipAddress/)
  }
  assert.equal((await send(base+'delete-passkey',{id:key.id},proof)).status,200)
  assert.equal(await db.prepare('SELECT 1 FROM passkey').first(),null)
})

test('self deletion requires a fresh bound session and protects operators and client owners',async t=>{
  const {db,user,send,proof,settings}=await googleFixture(t)
  const body={confirm:'DELETE',email:user.email}
  const erase=(over={},conf=settings)=>send('/account/security',body,{...proof,...over},conf)
  assert.equal((await erase({}, {...settings,ADMIN_USER_ID:user.id})).status,403)
  assert.equal((await erase({origin:'https://example.org'})).status,403)
  assert.equal((await erase({'X-Account-Proof':'bad'})).status,403)
  await db.prepare("INSERT INTO oauthClient(id,clientId,redirectUris,userId) VALUES ('test','test','[]',?)").bind(user.id).run()
  assert.equal((await erase()).status,403)
  await db.prepare('UPDATE oauthClient SET userId=NULL').run()
  await db.prepare("UPDATE session SET createdAt='2020-01-01T00:00:00.000Z'").run()
  assert.equal((await erase()).status,403)
  await db.prepare('UPDATE session SET createdAt=?').bind(new Date().toISOString()).run()
  assert.equal((await erase()).status,403)
  await db.prepare("INSERT INTO user (id,email,emailVerified,name,createdAt,updatedAt) VALUES ('operator','op@example.org',1,'Operator',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").run()
  const original=await db.prepare('SELECT id FROM session').first('id')
  await db.prepare("UPDATE session SET id='replacement'").run()
  assert.equal((await erase()).status,403)
  await db.prepare("UPDATE session SET id=?").bind(original).run()
  assert.equal((await send('/account/security',{...body,email:'other@example.org'},proof)).status,403)
  await setAccessModel(db,'test','private')
  await db.batch([
    db.prepare("INSERT INTO app_subject_grants VALUES('test',?)").bind(user.id),
    db.prepare("INSERT INTO app_email_invites(client_id,email) VALUES('test',?)").bind(user.email),
    db.prepare("INSERT INTO app_access_requests(client_id,subject,email,email_verified) VALUES('test',?,?,1)").bind(user.id,user.email)
  ])
  await db.batch([
    db.prepare("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('key','synthetic',?,'credential',1,'singleDevice',0)").bind(user.id),
    db.prepare("INSERT INTO oauthConsent(id,clientId,userId,scopes,createdAt,updatedAt) VALUES ('consent','test',?,'[]',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").bind(user.id),
    db.prepare("INSERT INTO oauthAccessToken(id,clientId,userId,token,scopes,createdAt,expiresAt) VALUES ('token','test',?,'synthetic','[]',CURRENT_TIMESTAMP,'2099-01-01T00:00:00.000Z')").bind(user.id)
  ])
  assert.equal((await erase()).status,200)
  assert.equal(await db.prepare('SELECT 1 FROM user WHERE id=?').bind(user.id).first(),null)
  for(const table of ['account','session','passkey','oauthAccessToken','oauthConsent','app_subject_grants','app_access_requests','app_email_invites'])
    assert.equal(await db.prepare('SELECT 1 FROM '+table).first(),null,table)
  assert.equal(await db.prepare('SELECT 1 FROM audit WHERE subject IS NOT NULL').first(),null)
  await assert.rejects(()=>db.prepare("INSERT INTO app_subject_grants VALUES('test',?)").bind(user.id).run())
  assert.ok(await db.prepare("SELECT 1 FROM audit WHERE event='account.deleted'").first())
  const replacement={id:'replacement',email:user.email,emailVerified:true}
  await db.prepare("INSERT INTO user (id,email,emailVerified,name,createdAt,updatedAt) VALUES (?, ?,1,'New',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").bind(replacement.id,user.email).run()
  assert.equal(await admit(db,'test',replacement),false)
  await setAccessModel(db,'test','invite')
  assert.equal(await admit(db,'test',replacement),false)
})

test('maintenance retries safely, expires records, keeps 12 months and authenticates recovery data',async t=>{
  const {db,user}=await googleFixture(t)
  await db.prepare(readFileSync('ops/migrations/0001_snapshots.sql','utf8')).run()
  const keys=generateKeyPairSync('rsa',{modulusLength:2048})
  const config={DB:db,ARCHIVE:db,PUBLIC_KEY:keys.publicKey.export({format:'der',type:'spki'}).toString('base64')}
  const pk=keys.privateKey.export({format:'der',type:'pkcs8'})
  const now=new Date()
  await db.batch([db.prepare("INSERT INTO audit(event,at) VALUES('old',1)"),
    db.prepare("INSERT INTO oauthClientAssertion VALUES('old','2000-01-01T00:00:00.000Z')"),
    db.prepare("INSERT INTO snapshots(month,payload) VALUES('2020-01','expired')")])
  await assert.rejects(()=>maintain({...config,PUBLIC_KEY:'invalid'},now))
  assert.ok(await db.prepare("SELECT failed FROM operations WHERE job='backup'").first('failed'))
  await maintain(config,now)
  await db.prepare("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<501) INSERT INTO audit(event,at) SELECT 'old',1 FROM n").run()
  await maintain(config,now)
  assert.equal(await db.prepare("SELECT backlog FROM operations WHERE job='cleanup'").first('backlog'),1)
  const record=await db.prepare('SELECT * FROM snapshots').first()
  assert.equal(record.payload.includes(user.email),false)
  assert.equal((await inspect(record,pk)).counts.user,1)
  await assert.rejects(()=>inspect({...record,month:'2020-02'},pk))
  await maintain(config,now)
  assert.equal(await db.prepare("SELECT backlog FROM operations WHERE job='cleanup'").first('backlog'),0)
  assert.equal((await db.prepare('SELECT payload FROM snapshots').first()).payload,record.payload)
  assert.equal(await db.prepare('SELECT 1 FROM oauthClientAssertion').first(),null)
  assert.equal(await db.prepare("SELECT 1 FROM audit WHERE event='old'").first(),null)
  assert.ok(await db.prepare('SELECT 1 FROM session').first())
  for(let i=1;i<=12;i++) await maintain(config,new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth()+i,2)))
  assert.equal(await db.prepare('SELECT count(*) n FROM snapshots').first('n'),12)
})

test('edge limits precede parsing, reject oversized bodies and keep private inputs out of audit',async t=>{
  const {send,settings,db}=await googleFixture(t)
  const path='/api/auth/oauth2/token?code=private-test'
  const result=await send(path,{secret:'private-test'},{},{...settings,PROTOCOL:{limit:async()=>({success:false})}})
  assert.equal(result.status,429)
  assert.equal(result.headers.get('Retry-After'),'60')
  assert.equal((await send(path,{s:'x'.repeat(65537)})).status,413)
  const log=JSON.stringify((await db.prepare('SELECT * FROM audit').all()).results)
  assert.match(log,/throttled/)
  assert.doesNotMatch(log,/private-test|@/)
})
test('operator sees alerts, effective invitations, escaped names and can end other sessions',async t=>{
  const {db,user,send,settings,headers:fixtureHeaders}=await googleFixture(t)
  settings.ADMIN_USER_ID=user.id
  await db.batch([
    db.prepare("INSERT INTO user (id,email,emailVerified,name,createdAt,updatedAt) VALUES ('other','other@example.org',1,'<script>unsafe</script>',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"),
    db.prepare("INSERT INTO session(id,userId,token,createdAt,updatedAt,expiresAt) VALUES('test','other','secret-fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'2099-01-01T00:00:00.000Z')"),
    db.prepare("INSERT INTO oauthClient(id,clientId,redirectUris,name) VALUES('app','app','[]','Example')"),
    db.prepare("INSERT INTO app_access_models VALUES('app','invite')"),
    db.prepare("INSERT INTO app_email_invites(client_id,email) VALUES('app','other@example.org')"),
    db.prepare("INSERT INTO operations(job,failed) VALUES('backup',unixepoch())"),
    db.prepare("INSERT INTO operations(job,succeeded,backlog) VALUES('cleanup',unixepoch(),1)"),
    db.prepare("INSERT INTO audit(event,status) VALUES('exchange.failed',503)")
  ])
  const page=await (await send('/admin')).text()
  for(const label of ['Monthly backup failed','Expired records remain','Server errors in','1 restricted apps','&lt;script&gt;unsafe','invite open']) assert.ok(page.includes(label),label)
  assert.doesNotMatch(page,/secret-fixture|<script>unsafe/)
  const post=(action,target)=>worker.fetch(new Request(ORIGIN+'/admin',{method:'POST',headers:fixtureHeaders,
    body:new URLSearchParams({client:'app',action,target})}),settings)
  assert.equal((await post('sessions',user.id)).status,400)
  assert.equal((await post('sessions','other')).status,303)
  assert.equal(await db.prepare("SELECT 1 FROM session WHERE userId='other'").first(),null)
  assert.equal((await post('revoke','other')).status,303)
  assert.equal(await db.prepare('SELECT 1 FROM app_email_invites WHERE revoked_at IS NULL').first(),null)
  assert.ok(await db.prepare("SELECT 1 FROM audit WHERE event='operator.endSessions'").first())
})

test('a configured issuer keeps its display identity, host and UI header',async t=>{
  const {db}=await fixture(t)
  const settings={...env,DB:db,APP_NAME:'Example Accounts',APP_SHORT_NAME:'Example',UI_HEADER:'X-Example-App'}
  const get=(path,headers={})=>worker.fetch(new Request(ORIGIN+path,{headers}),settings)
  for(const path of ['/','/login','/account','/privacy','/terms']){
    const page=await get(path)
    assert.equal(page.status,200)
    const body=await page.text()
    assert.match(body,/data-app-name="Example Accounts"/)
    assert.match(body,/data-ui-header="X-Example-App"/)
    assert.doesNotMatch(body,/Live Demo|demo-reset/)
    if(path==='/privacy')assert.match(body,/mailto:support@example.com/)
  }
  const options='/api/auth/passkey/generate-authenticate-options'
  assert.equal((await get(options)).status,403)
  assert.equal((await get(options,{'X-Other':'1'})).status,403)
  const challenge=await get(options,{'X-Example-App':'1'})
  assert.equal(challenge.status,200)
  const result=await challenge.json()
  assert.equal(result.rpId,new URL(ORIGIN).hostname)
  assert.equal(result.userVerification,'required')
  const discovery=await get('/api/auth/.well-known/openid-configuration')
  assert.equal((await discovery.json()).issuer,ORIGIN+'/api/auth')
  const invalid=await worker.fetch(new Request(ORIGIN+'/'),{...settings,APP_NAME:'<unsafe>',APP_SHORT_NAME:'<unsafe>',UI_HEADER:'Cookie'})
  const fallback=await invalid.text()
  assert.doesNotMatch(fallback,/unsafe/)
  assert.match(fallback,/data-ui-header="X-XAuth"/)
  assert.match(fallback,/data-app-name="XAuth"/)
})
