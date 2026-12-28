import {test} from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'
import * as oauth from 'oauth4webapi'
import {createAuthClient} from '../packages/client/src/index.ts'
import {fixture,env,ORIGIN,googleSignIn} from './fixture.mjs'
import worker from '../src/index.ts'
import {grantAccess,revokeAccess,setAccessModel} from '../src/admission.ts'
import {blockAccount,unblockAccount} from '../src/accounts.ts'

const resource='https://cookbook.example.com/api/mcp', second='https://other.example.com/api'
const redirect='https://client.example.org/connect'
const read='recipes.read', both='recipes.read recipes.write'
const permissions={[read]:'Read your private recipes','recipes.write':'Save copies and edit drafts'}
const pkce=()=>{
  const verifier=randomBytes(32).toString('base64url')
  return {verifier,challenge:createHash('sha256').update(verifier).digest('base64url')}
}
async function issuer(t){
  const f=await fixture(t),{db,user,headers,endpoint}=f
  const settings={...env,DB:db,ADMIN_USER_ID:user.id}
  let visitor=1
  const send=(url,init={})=>{
    const request=new Request(new URL(url,ORIGIN),init)
    request.headers.set('cf-connecting-ip','192.0.2.'+(visitor++))
    return worker.fetch(request,settings)
  }
  await db.prepare('UPDATE user SET emailVerified=1').run()
  const admin=body=>send('/admin',{method:'POST',headers,body:new URLSearchParams(body)})
  const site=await (await admin({action:'create',name:'Website',origin:'https://cookbook.example.com',model:'private'})).json()
  await grantAccess(db,site.client_id,user.id)
  settings.DELEGATED_APIS=[{resource,name:'Cookbook API',websiteClientId:site.client_id,permissions},
    {resource:second,name:'Second API',websiteClientId:site.client_id,permissions}]
  const register=async (api,method='none',offline='1')=>{
    const res=await admin({action:'delegate',resource:api,name:'Example Assistant',redirect,method,scope:both,offline})
    assert.equal(res.status,200,'registration')
    return res.json()
  }
  const client=await register(resource)
  const metadata=await (await send('/.well-known/oauth-authorization-server/api/auth')).json()
  const start=async(overrides={},own=headers,extra='')=>{
    const {verifier,challenge}=pkce()
    const params=new URLSearchParams({client_id:client.client_id,resource,redirect_uri:redirect,scope:read,
      state:crypto.randomUUID(),response_type:'code',code_challenge:challenge,code_challenge_method:'S256',...overrides})
    const response=await send(metadata.authorization_endpoint+'?'+params+extra,{headers:own})
    const location=new URL(response.headers.get('location')??'/',ORIGIN)
    return {response,location,params,verifier}
  }
  const consent=async(flow,own=headers)=>{
    assert.equal(flow.location.pathname,'/consent','authorize '+flow.response.status)
    const page=await send(flow.location,{headers:own})
    const html=await page.text(), proof=html.match(/data-proof="([^"]+)"/)?.[1]
    const reply=(accept,as=own,query=flow.location.search.slice(1))=>send(endpoint+'/oauth2/consent',{method:'POST',
      headers:{...as,'Content-Type':'application/json','X-Auth-Consent':proof},body:JSON.stringify({accept,oauth_query:query})})
    return {page,html,reply}
  }
  const approve=async(overrides={},own=headers)=>{
    const flow=await start(overrides,own)
    const {page,html,reply}=await consent(flow,own)
    assert.equal(page.status,200,'consent page')
    assert.match(html,/data-proof=/)
    const res=await reply(true)
    assert.equal(res.status,200,'approval')
    const callback=new URL((await res.json()).url)
    assert.equal(callback.origin,new URL(redirect).origin)
    assert.equal(callback.searchParams.get('state'),flow.params.get('state'))
    assert.equal(callback.searchParams.get('iss'),endpoint)
    const code=callback.searchParams.get('code')
    assert.ok(code)
    const redeem=(changes={},auth={},extra='')=>{
      const body=new URLSearchParams({grant_type:'authorization_code',client_id:flow.params.get('client_id'),
        redirect_uri:flow.params.get('redirect_uri'),code,code_verifier:flow.verifier,resource:flow.params.get('resource')})
      for(const [k,v] of Object.entries(changes)) v===null?body.delete(k):body.set(k,v)
      return send(metadata.token_endpoint,{method:'POST',headers:{...auth,'content-type':'application/x-www-form-urlencoded'},body:body+extra})
    }
    return {redeem,html,reply}
  }
  const issue=async(...args)=>{
    const {redeem}=await approve(...args), result=await redeem()
    assert.equal(result.status,200,'exchange '+(result.ok?'':(await result.clone().json()).error))
    return result.json()
  }
  const status=async(token,api=resource)=>{
    const res=await send(metadata.delegated_status_endpoint,{method:'POST',headers:{authorization:'Bearer '+token},
      body:new URLSearchParams({resource:api})})
    assert.equal(res.status,200)
    return (await res.json()).active
  }
  const refresh=(token,changes={},auth={})=>{
    const body=new URLSearchParams({grant_type:'refresh_token',refresh_token:token,resource,client_id:client.client_id})
    for(const [key,value] of Object.entries(changes)) value===null?body.delete(key):body.set(key,value)
    return send(metadata.token_endpoint,{method:'POST',headers:auth,body})
  }
  const list=async(own=headers)=>(await send('/account/connections',{headers:{...own,'X-XAuth':'1'}})).json()
  const revoke=(data,own=headers)=>send('/account/connections',{method:'POST',headers:{...own,'X-XAuth':'1','content-type':'application/json'},
    body:JSON.stringify({session:data.session,id:data.connections[0].id})})
  const validate=(token,api=resource,skew=0)=>oauth.validateJwtAccessToken(metadata,
    new Request(api,{headers:{authorization:'Bearer '+token}}),api,
    {signingAlgorithms:['RS256'],[oauth.clockTolerance]:0,[oauth.clockSkew]:skew,[oauth.customFetch]:send})
  return {...f,settings,send,admin,site,client,metadata,register,start,consent,approve,issue,status,list,revoke,validate,refresh}
}

test('API signing keys do not change website ID token discovery',async t=>{
  const {send,settings,endpoint,issue,validate}=await issuer(t)
  const check=async()=>{
    for(const url of [endpoint+'/.well-known/openid-configuration',endpoint+'/.well-known/oauth-authorization-server',
      '/.well-known/oauth-authorization-server/api/auth']){
      const doc=await (await send(url)).json()
      assert.deepEqual(doc.id_token_signing_alg_values_supported,['EdDSA'])
    }
  }
  await check()
  const token=await issue()
  assert.equal((await validate(token.access_token)).aud,resource)
  await check()
  delete settings.DELEGATED_APIS
  await check()
})

test('API-only code, discovery, signature and current connection',async t=>{
  const {send,metadata,client,endpoint,user,approve,status,validate,list,revoke}=await issuer(t)
  assert.equal(metadata.issuer,endpoint)
  assert.equal(metadata.jwks_uri,endpoint+'/jwks')
  assert.equal(metadata.registration_endpoint,undefined)
  assert.deepEqual(metadata.code_challenge_methods_supported,['S256'])
  assert.deepEqual(metadata.scopes_supported,[...Object.keys(permissions),'offline_access'])
  assert.ok(metadata.grant_types_supported.includes('refresh_token'))
  assert.ok(metadata.token_endpoint_auth_methods_supported.includes('none'))
  const {redeem,html,reply}=await approve()
  for(const text of ['Cookbook API','Example Assistant',resource,permissions[read]]) assert.ok(html.includes(text),text)
  assert.ok(!html.includes(permissions['recipes.write']))
  const res=await redeem()
  assert.equal(res.status,200,'exchange '+(res.ok?'':(await res.clone().json()).error))
  const tokens=await res.json(), token=tokens.access_token
  assert.equal(tokens.scope,read)
  assert.equal(tokens.expires_in,300)
  assert.equal(tokens.id_token,undefined)
  assert.equal(tokens.refresh_token,undefined)
  const claims=await validate(token)
  assert.equal(claims.iss,endpoint)
  assert.equal(claims.sub,user.id)
  assert.equal(claims.aud,resource)
  assert.equal(claims.client_id,client.client_id)
  assert.equal(claims.scope,read)
  assert.equal(claims.exp-claims.iat,300)
  assert.ok(claims.jti && !claims.email && !claims.name)
  assert.equal(await status(token),true)
  assert.equal(await status(token,second),false)
  assert.equal(await status(token+'x'),false)
  await assert.rejects(validate(token+'x'))
  await assert.rejects(validate(token,second))
  await assert.rejects(validate(token,resource,301))
  assert.equal((await send(endpoint+'/oauth2/userinfo',{headers:{authorization:'Bearer '+token}})).ok,false)
  const grants=await list()
  assert.equal(grants.connections[0].resource,resource)
  assert.equal((await revoke(grants)).status,204)
  assert.equal(await status(token),false)
  assert.equal((await reply(true)).ok,false)
  assert.equal((await redeem()).ok,false)
})

test('refusal preserves read, approving write replaces it, reconnect cannot revive earlier tokens',async t=>{
  const {issue,consent,start,validate,status,list,revoke,endpoint,settings}=await issuer(t)
  const first=await issue()
  const flow=await start({scope:both})
  const {reply,html}=await consent(flow)
  assert.ok(html.includes(permissions['recipes.write']))
  const denied=new URL((await (await reply(false)).json()).url)
  assert.equal(denied.searchParams.get('error'),'access_denied')
  assert.equal(denied.searchParams.get('iss'),endpoint)
  assert.equal(denied.searchParams.get('state'),flow.params.get('state'))
  assert.equal(denied.searchParams.has('code'),false)
  assert.equal((await reply(true)).ok,false)
  assert.equal(await status(first.access_token),true)
  const stale=await list()
  const next=await issue({scope:both})
  assert.equal((await validate(next.access_token)).scope,both)
  assert.equal(await status(first.access_token),false)
  assert.equal((await revoke(stale)).status,403)
  assert.equal(await status(next.access_token),true)
  assert.equal((await revoke(await list())).status,204)
  const last=await issue()
  assert.equal(await status(next.access_token),false)
  assert.equal(await status(last.access_token),true)
  settings.DELEGATED_APIS.shift()
  assert.equal(await status(last.access_token),false)
})

test('exact resource, client, callback, PKCE, scope and code bindings',async t=>{
  const {start,approve,register,site,client,admin,settings,send,headers,endpoint}=await issuer(t)
  const other=await register(second)
  const dashboard=await (await send('/admin',{headers})).text()
  assert.ok(dashboard.includes('Register API client'))
  assert.equal((await admin({action:'delegate',resource,name:'Bad',redirect:'https://*.example.org',method:'none',scope:read})).status,400)
  for(const fields of [
    {resource:resource+'/'},{resource:second},{resource:''},{resource:'https://unknown.example.com'},
    {client_id:site.client_id},{client_id:other.client_id},{redirect_uri:redirect+'/'},{redirect_uri:redirect+'?next=evil'},
    {scope:''},{scope:read+' email'},{scope:read+' recipes.delete'},{scope:'openid'},
    {code_challenge_method:'plain'},{code_challenge:'abc'},{prompt:'none'}
  ]) assert.equal((await start(fields)).response.status,400,Object.keys(fields).join(','))
  for(const extra of ['&resource='+encodeURIComponent(resource),'&scope=recipes.write','&redirect_uri='+redirect])
    assert.equal((await start({},headers,extra)).response.status,400)
  const noResource=await start()
  noResource.params.delete('resource')
  assert.equal((await send(endpoint+'/oauth2/authorize?'+noResource.params,{headers})).status,400)
  const {redeem}=await approve()
  for(const fields of [{resource:second},{client_id:other.client_id},{redirect_uri:redirect+'/'},{code_verifier:pkce().verifier}]){
    assert.ok([400,401].includes((await redeem(fields)).status))
  }
  assert.equal((await redeem({}, {},'&resource='+resource)).status,400)
  for(const fields of [{scope:both},{resource:null},{code_verifier:null}]){
    const attempt=await approve()
    assert.equal((await attempt.redeem(fields)).status,400)
  }
  const single=await approve()
  const pair=await Promise.all([single.redeem(),single.redeem()])
  assert.equal(pair.filter(r=>r.status===200).length,1)
  const before=await start()
  const view=await (await send(before.location,{headers})).text()
  const proof=view.match(/data-proof="([^"]+)"/)[1]
  settings.DELEGATED_APIS[0]={...settings.DELEGATED_APIS[0],name:'Changed API'}
  const changed=await send(endpoint+'/oauth2/consent',{method:'POST',headers:{...headers,'X-Auth-Consent':proof,'content-type':'application/json'},
    body:JSON.stringify({accept:true,oauth_query:before.location.search.slice(1)})})
  assert.equal(changed.status,403)
  assert.equal((await send(endpoint+'/oauth2/register',{method:'POST'})).status,404)
  assert.ok(client.client_id)
})

test('two accounts and two APIs stay independent, even across account switches and grant withdrawal',async t=>{
  const {db,settings,site,headers,client,issue,validate,status,approve,start,consent,list,revoke,register,user}=await issuer(t)
  const other=await register(second)
  const first=await issue()
  const elsewhere=await issue({client_id:other.client_id,resource:second})
  const guest=await googleSignIn(settings,{sub:'another',email:'guest@example.org',email_verified:true})
  const own={...headers,cookie:guest.cookie}
  const subject=await db.prepare("SELECT id FROM user WHERE email='guest@example.org'").first('id')
  const pending=await start({},own)
  assert.equal((await consent(pending,own)).page.status,403)
  await grantAccess(db,site.client_id,subject)
  const choice=await consent(pending,own)
  assert.equal((await choice.reply(true,headers)).status,403)
  assert.equal((await choice.reply(true,{...own,origin:'https://different.example.com'})).status,403)
  const guestToken=await issue({},own)
  assert.equal((await validate(guestToken.access_token)).sub,subject)
  assert.notEqual(subject,user.id)
  const guestGrants=await list(own), mine=await list()
  assert.equal(guestGrants.connections.length,1)
  assert.equal(mine.connections.length,2)
  assert.equal((await revoke({...mine,session:guestGrants.session},own)).status,403)
  assert.equal((await revoke({...mine,connections:mine.connections.filter(c=>c.resource===resource)})).status,204)
  assert.equal(await status(first.access_token),false)
  assert.equal(await status(elsewhere.access_token,second),true)
  assert.equal(await status(guestToken.access_token),true)
  const outstanding=await approve({client_id:client.client_id})
  await revokeAccess(db,site.client_id,user.id)
  assert.equal(await status(elsewhere.access_token,second),false)
  await grantAccess(db,site.client_id,user.id)
  assert.equal((await outstanding.redeem()).status,400)
  assert.equal(await status(elsewhere.access_token,second),false)
  await blockAccount(db,subject)
  assert.equal(await status(guestToken.access_token),false)
  await unblockAccount(db,subject)
  assert.equal(await status(guestToken.access_token),false)
})

test('expiry, explicit revocation before exchange, and model changes fail closed',async t=>{
  const {issue,approve,list,revoke,db,status,site}=await issuer(t)
  const pending=await approve()
  assert.equal((await revoke(await list())).status,204)
  assert.equal((await pending.redeem()).status,400)
  const expired=await approve()
  await db.prepare('UPDATE delegated_grants SET expires=unixepoch()-1').run()
  assert.equal((await expired.redeem()).status,400)
  const tokens=await issue()
  await db.prepare('UPDATE delegated_grants SET expires=unixepoch()-1').run()
  assert.equal(await status(tokens.access_token),false)
  assert.deepEqual((await list()).connections,[])
  const latest=await issue()
  await setAccessModel(db,site.client_id,'public')
  assert.equal(await status(latest.access_token),false)
})

test('confidential clients authenticate and introspection follows revocation',async t=>{
  const {register,approve,send,metadata,status,revoke,list}=await issuer(t)
  for(const method of ['client_secret_basic','client_secret_post']){
    const {client_id,client_secret}=await register(resource,method)
    const {redeem}=await approve({client_id})
    assert.equal((await redeem()).ok,false)
    const basic=method==='client_secret_basic'
    const headers=basic?{authorization:'Basic '+btoa(client_id+':'+client_secret)}:{}
    const result=await redeem(basic?{client_id:null}:{client_secret},headers)
    assert.equal(result.status,200)
    const token=(await result.json()).access_token
    const inspect=async()=>(await (await send(metadata.introspection_endpoint,{method:'POST',headers,
      body:new URLSearchParams(basic?{token}:{token,client_id,client_secret})})).json()).active
    assert.equal(await status(token),true)
    assert.equal(await inspect(),true)
    assert.equal((await revoke(await list())).status,204)
    assert.equal(await inspect(),false)
  }
})

test('website SDK and delegated JWT share the same issuer and subject, revocation leaves sign-in intact',async t=>{
  const {send,site,headers,endpoint,issue,validate,consent,list,revoke,start,settings}=await issuer(t)
  const token=await issue()
  const claims=await validate(token.access_token)
  const origin='https://cookbook.example.com'
  const sdk=createAuthClient({ISSUER:endpoint,APP_ORIGIN:origin,CLIENT_ID:site.client_id,CLIENT_SECRET:site.client_secret,
    SESSION_SECRET:randomBytes(32).toString('base64url')},{fetch:send})
  const login=await sdk.handle(new Request(origin+'/auth/login'))
  const response=await send(login.headers.get('location'),{headers})
  const location=new URL(response.headers.get('location'),ORIGIN)
  const page=await consent({location,response})
  assert.ok(!page.html.includes('Cookbook API'))
  const approved=await page.reply(true)
  const signed=await sdk.handle(new Request((await approved.json()).url,
    {headers:{cookie:login.headers.get('set-cookie').split(';')[0]}}))
  assert.equal(signed.status,303)
  const cookie=signed.headers.getSetCookie().map(v=>v.split(';')[0]).join('; ')
  const session=()=>sdk.getSession(new Request(origin,{headers:{cookie}}))
  assert.equal((await session()).sub,claims.sub)
  assert.equal((await session()).issuer,claims.iss)
  assert.equal((await revoke(await list())).status,204)
  assert.equal((await session()).sub,claims.sub)
  assert.ok((await (await send(endpoint+'/get-session',{headers})).json()).user)
  const flow=await start({scope:both+' offline_access'},{})
  assert.equal(flow.location.pathname,'/login')
  const query=flow.location.search.slice(1)
  const google=await send(endpoint+'/sign-in/social',{method:'POST',headers:{origin:ORIGIN,'content-type':'application/json'},
    body:JSON.stringify({provider:'google',callbackURL:'/account',errorCallbackURL:'/login',oauth_query:query})})
  const upstream=new URL((await google.json()).url)
  assert.deepEqual(upstream.searchParams.get('scope').split(' ').sort(),['email','openid','profile'])
  assert.equal(upstream.searchParams.has('resource'),false)
  const guest=await googleSignIn(settings,{sub:'new',email:'new@example.org',email_verified:true},{query})
  assert.equal(new URL(guest.location,ORIGIN).pathname,'/consent')
})

test('a dedicated client can be limited to read and withdrawn without disabling the website',async t=>{
  const {admin,site,client,status,issue,send,headers,start,settings,list}=await issuer(t)
  const limited=await (await admin({action:'delegate',resource,name:'Reader',redirect,method:'none',scope:read})).json()
  assert.equal((await start({client_id:limited.client_id,scope:both})).response.status,400)
  const token=await issue({client_id:limited.client_id})
  const independent=await issue()
  const dashboard=await (await send('/admin',{headers})).text()
  assert.ok(dashboard.includes(limited.client_id))
  assert.equal((await admin({action:'disable-delegate',client:site.client_id,target:resource})).status,400)
  assert.equal((await admin({action:'disable-delegate',client:limited.client_id,target:resource})).status,303)
  assert.equal(await status(token.access_token),false)
  assert.equal(await status(independent.access_token),true)
  assert.deepEqual((await list()).connections.map(c=>c.clientId),[client.client_id])
  assert.equal((await start({client_id:limited.client_id})).response.status,400)
  delete settings.DELEGATED_APIS
  assert.equal((await start({client_id:client.client_id})).response.status,400)
  assert.doesNotMatch(await (await send('/account')).text(),/connections-panel/)
})

const offline=read+' offline_access'
test('offline approval renews across logout, rotates once and detects replay',async t=>{
  const {approve,validate,refresh,list,send,headers,endpoint,status,db}=await issuer(t)
  const {redeem,html}=await approve({scope:offline})
  assert.match(html,/after sign-out/)
  assert.match(html,/30 days/)
  assert.match(html,/90 days/)
  const res=await redeem()
  assert.equal(res.status,200,'offline code exchange')
  const first=await res.json()
  assert.ok(first.refresh_token)
  assert.equal(first.expires_in,300)
  assert.equal(first.id_token,undefined)
  const claims=await validate(first.access_token)
  assert.equal(claims.scope,offline)
  const grants=await list()
  assert.equal(grants.connections.length,1)
  assert.ok(grants.connections[0].expires>Math.floor(Date.now()/1000)+29*86400)
  assert.equal((await send(endpoint+'/sign-out',{method:'POST',headers:{...headers,'content-type':'application/json'},body:'{}'})).status,200)
  assert.equal(await db.prepare('SELECT count(*) n FROM session').first('n'),0)
  assert.equal(await status(first.access_token),true)
  const renewed=await refresh(first.refresh_token)
  assert.equal(renewed.status,200,'refresh after logout')
  const next=await renewed.json()
  assert.ok(next.refresh_token && next.refresh_token!==first.refresh_token)
  assert.equal((await validate(next.access_token)).sub,claims.sub)
  assert.equal(await status(next.access_token),true)
  assert.equal(await status(first.access_token),false)
  assert.equal((await refresh(first.refresh_token)).status,400)
  assert.equal(await status(next.access_token),false)
  assert.equal((await refresh(next.refresh_token)).status,400)
})

test('offline access needs both client permission and consent for an API scope',async t=>{
  const {register,issue,start,headers,send,endpoint,status,settings,site}=await issuer(t)
  const online=await register(resource,'none','0')
  assert.equal((await start({client_id:online.client_id,scope:offline})).response.status,400)
  for(const scope of ['offline_access',offline+' offline_access',offline+' email']){
    assert.equal((await start({scope})).response.status,400)
  }
  const website=await start({client_id:site.client_id,redirect_uri:'https://cookbook.example.com/auth/callback',
    scope:'openid offline_access'})
  website.params.delete('resource')
  const attempt=await send(endpoint+'/oauth2/authorize?'+website.params,{headers})
  assert.equal(new URL(attempt.headers.get('location'),ORIGIN).searchParams.get('error'),'invalid_scope')
  const sessionOnly=await issue()
  assert.equal(sessionOnly.refresh_token,undefined)
  assert.equal((await send(endpoint+'/sign-out',{method:'POST',headers:{...headers,'content-type':'application/json'},body:'{}'})).status,200)
  assert.equal(await status(sessionOnly.access_token),false)
  const discovery=await (await send(endpoint+'/.well-known/openid-configuration')).json()
  assert.ok(!discovery.scopes_supported.includes('offline_access'))
  delete settings.DELEGATED_APIS
  const off=await (await send('/.well-known/oauth-authorization-server/api/auth')).json()
  assert.ok(!off.scopes_supported.includes('offline_access'))
})

test('refresh preserves the original resource, client, subject and permissions',async t=>{
  const {register,issue,validate,refresh,status,site,settings,db}=await issuer(t)
  const other=await register(second)
  const initial=await issue({scope:offline})
  const token=initial.refresh_token
  const caller=await validate(initial.access_token)
  for(const bad of [{resource:second},{resource:resource+'/'},{resource:''},{client_id:other.client_id},
    {client_id:site.client_id},{scope:both+' offline_access'},{scope:read},{scope:'offline_access'}]){
    assert.ok([400,401].includes((await refresh(token,bad)).status))
  }
  assert.equal(await status(initial.access_token),true)
  const renewed=await refresh(token,{resource:null})
  assert.equal(renewed.status,200)
  const next=await renewed.json(), claims=await validate(next.access_token)
  assert.equal(claims.scope,offline)
  assert.equal(claims.aud,caller.aud)
  assert.equal(claims.client_id,caller.client_id)
  assert.equal(claims.sub,caller.sub)
  assert.ok(claims.jti!==caller.jti)
  assert.equal(next.expires_in,300)
  const storage=await db.prepare('SELECT token FROM oauthRefreshToken').all()
  assert.equal(storage.results.some(r=>[token,next.refresh_token].includes(r.token)),false)
  settings.DELEGATED_APIS[0]={...settings.DELEGATED_APIS[0],permissions:{'recipes.write':'Write only'}}
  assert.equal((await refresh(next.refresh_token)).status,400)
  assert.equal(await status(next.access_token),false)
})

test('access expiry permits renewal, 30 days idle and 90 days absolute require new consent',async t=>{
  const {issue,refresh,status,list,db}=await issuer(t)
  const now=()=>Math.floor(Date.now()/1000)
  const row=()=>db.prepare('SELECT expires,max_expires FROM delegated_grants').first()
  const first=await issue({scope:offline})
  const start=await row()
  assert.ok(Math.abs(start.max_expires-now()-90*86400)<30)
  assert.ok(Math.abs(start.expires-now()-30*86400)<30)
  await db.prepare('UPDATE delegated_grants SET access_expires=unixepoch()-1,expires=unixepoch()+60').run()
  assert.equal(await status(first.access_token),false)
  const rotated=await refresh(first.refresh_token)
  assert.equal(rotated.status,200)
  const next=await rotated.json(), renewed=await row()
  assert.equal(renewed.max_expires,start.max_expires)
  assert.ok(Math.abs(renewed.expires-now()-30*86400)<30)
  await db.prepare('UPDATE delegated_grants SET max_expires=unixepoch()+600').run()
  const final=await refresh(next.refresh_token)
  assert.equal(final.status,200)
  const last=await final.json(), capped=await row()
  assert.equal(capped.expires,capped.max_expires)
  await db.prepare('UPDATE delegated_grants SET max_expires=unixepoch()+120').run()
  assert.equal((await refresh(last.refresh_token)).status,400)
  await db.prepare('UPDATE delegated_grants SET max_expires=unixepoch()-1,expires=unixepoch()-1').run()
  assert.equal(await status(last.access_token),false)
  assert.equal((await refresh(last.refresh_token)).status,400)
  const idle=await issue({scope:offline})
  await db.prepare('UPDATE delegated_grants SET expires=unixepoch()-1').run()
  assert.equal((await refresh(idle.refresh_token)).status,400)
  assert.deepEqual((await list()).connections,[])
})

test('revocation and the operator controls cut off refresh and active tokens, without resurrection',async t=>{
  const {issue,refresh,db,site,user,list,revoke,status,admin,client}=await issuer(t)
  for(const end of [
    async()=>assert.equal((await revoke(await list())).status,204),
    async()=>{await revokeAccess(db,site.client_id,user.id);await grantAccess(db,site.client_id,user.id)},
    async()=>assert.equal((await admin({action:'disable-delegate',client:client.client_id,target:resource})).status,303)
  ]){
    const tokens=await issue({scope:offline})
    const current=await (await refresh(tokens.refresh_token)).json()
    assert.equal(await status(current.access_token),true)
    await end()
    assert.equal(await status(current.access_token),false)
    assert.equal((await refresh(current.refresh_token)).ok,false)
    assert.equal(await db.prepare('SELECT count(*) AS n FROM oauthRefreshToken').first('n'),0)
  }
})

test('blocking a user ends all offline families across resources even after unblock',async t=>{
  const {register,db,user,issue,status,refresh}=await issuer(t)
  const other=await register(second)
  const a=await issue({scope:offline})
  const b=await issue({scope:offline,client_id:other.client_id,resource:second})
  await blockAccount(db,user.id)
  await unblockAccount(db,user.id)
  assert.equal(await status(a.access_token),false)
  assert.equal(await status(b.access_token,second),false)
  assert.equal((await refresh(a.refresh_token)).status,400)
  assert.equal((await refresh(b.refresh_token,{resource:second,client_id:other.client_id})).status,400)
})

test('concurrent refresh reuse closes the family and cannot mint two successors',async t=>{
  const {issue,refresh,status,db}=await issuer(t)
  const initial=await issue({scope:offline})
  const results=await Promise.all([refresh(initial.refresh_token),refresh(initial.refresh_token)])
  assert.ok(results.every(r=>[200,400].includes(r.status)))
  assert.ok(results.filter(r=>r.ok).length<=1)
  for(const res of results) if(res.ok){
    const token=await res.json()
    assert.equal(await status(token.access_token),false)
    assert.equal((await refresh(token.refresh_token)).status,400)
  }
  assert.equal(await status(initial.access_token),false)
  assert.equal(await db.prepare('SELECT count(*) AS n FROM oauthRefreshToken').first('n'),0)
})

test('confidential refresh and authenticated refresh revocation use the registered client',async t=>{
  const {register,send,metadata,approve,refresh,status}=await issuer(t)
  const {client_id,client_secret}=await register(resource,'client_secret_basic')
  const auth={authorization:'Basic '+btoa(client_id+':'+client_secret)}
  const {redeem}=await approve({client_id,scope:offline})
  const initial=await (await redeem({client_id:null},auth)).json()
  assert.ok(initial.refresh_token)
  assert.equal((await refresh(initial.refresh_token,{client_id})).ok,false)
  const response=await refresh(initial.refresh_token,{client_id:null},auth)
  assert.equal(response.status,200)
  const next=await response.json()
  const inspect=async token=>(await (await send(metadata.introspection_endpoint,{method:'POST',headers:auth,
    body:new URLSearchParams({token,token_type_hint:'refresh_token'})})).json()).active
  assert.equal(await inspect(next.refresh_token),true)
  assert.equal(await inspect(initial.refresh_token),false)
  const revoke=await send(metadata.revocation_endpoint,{method:'POST',headers:auth,
    body:new URLSearchParams({token:next.refresh_token,token_type_hint:'refresh_token'})})
  assert.equal(revoke.ok,true)
  assert.equal(await inspect(next.refresh_token),false)
  assert.equal(await status(next.access_token),false)
  assert.equal((await refresh(next.refresh_token,{client_id:null},auth)).status,400)
})

test('withdrawing during rotation prevents delivery of either credential',async t=>{
  const {issue,refresh,status,db}=await issuer(t)
  const first=await issue({scope:offline})
  // Simulate withdrawal between provider issuance and the final grant check.
  await db.prepare(`CREATE TRIGGER withdraw_in_flight AFTER INSERT ON oauthRefreshToken BEGIN
    DELETE FROM delegated_grants WHERE family=NEW.authorizationCodeId;
  END`).run()
  const result=await refresh(first.refresh_token)
  assert.equal(result.status,400)
  const response=await result.json()
  assert.ok(!response.access_token && !response.refresh_token)
  assert.equal(await status(first.access_token),false)
  assert.equal(await db.prepare('SELECT count(*) AS n FROM oauthRefreshToken').first('n'),0)
})

test('refusal leaves renewal intact and a fresh approval replaces only the old family',async t=>{
  const {issue,refresh,consent,start,status,validate}=await issuer(t)
  const first=await issue({scope:offline})
  const expanded=both+' offline_access'
  const {reply}=await consent(await start({scope:expanded}))
  assert.equal((await reply(false)).status,200)
  const current=await (await refresh(first.refresh_token)).json()
  assert.equal((await validate(current.access_token)).scope,offline)
  const second=await issue({scope:expanded})
  assert.equal(await status(current.access_token),false)
  assert.equal((await refresh(first.refresh_token)).status,400)
  assert.equal((await refresh(current.refresh_token)).status,400)
  assert.equal(await status(second.access_token),true)
  const next=await refresh(second.refresh_token)
  assert.equal(next.status,200)
  assert.equal((await validate((await next.json()).access_token)).scope,expanded)
})

test('public clients can disconnect with the latest refresh credential',async t=>{
  const {issue,refresh,send,metadata,client,status,db}=await issuer(t)
  const issued=await issue({scope:offline})
  const result=await refresh(issued.refresh_token,{scope:'offline_access '+read})
  assert.equal(result.status,200)
  const next=await result.json()
  const revoke=await send(metadata.revocation_endpoint,{method:'POST',
    body:new URLSearchParams({client_id:client.client_id,token:next.refresh_token,token_type_hint:'refresh_token'})})
  assert.equal(revoke.ok,true)
  assert.equal(await status(next.access_token),false)
  assert.equal((await refresh(next.refresh_token)).status,400)
  assert.ok(await db.prepare("SELECT 1 FROM audit WHERE event='delegation.refreshed'").first())
})

// Provision disposable demo accounts through the same operator flow as production.
async function managedFixture(t,{withSample=false}={}){
  const f=await issuer(t)
  const directory=await f.register(resource)
  f.settings.INTERACTIVE={limit:async()=>({success:true})}
  f.settings.REVIEWER_ACCESS='managed'
  await setAccessModel(f.db,f.site.client_id,'public')
  const form=(username,changes={})=>({action:'reviewer-create',username,client:directory.client_id,
    reviewPassword:randomBytes(32).toString('hex'),resource,redirect,scope:both,offline:'1',...changes})
  const row=username=>f.db.prepare('SELECT * FROM reviewer_accounts WHERE username=?').bind(username).first()
  const add=async (username,changes={})=>{
    const fields=form(username,changes)
    const result=await f.admin(fields)
    assert.equal(result.status,303)
    const record=await row(username)
    assert.ok(record.passwordHash!==fields.reviewPassword)
    return {username,password:fields.reviewPassword}
  }
  const manage=async (login,action,changes={})=>{
    const {subject,generation}=await row(login.username)
    return f.admin({action:'reviewer-'+action,target:subject,generation,...changes})
  }
  const sample=withSample?await add('sample'):undefined
  const begin=async(overrides={},browser={})=>{
    const flow=await f.start({client_id:directory.client_id,scope:offline,...overrides},browser)
    const html=await (await f.send(flow.location,{headers:browser})).text()
    const url=new URL('/review'+flow.location.search,ORIGIN)
    const page=await f.send(url,{headers:browser})
    const form=await page.text()
    const proof=form.match(/data-proof="([^"]+)"/)?.[1]
    const submit=(values={},headers={},target=url)=>f.send(target,{method:'POST',
      headers:{...browser,origin:ORIGIN,'content-type':'application/json','X-Auth-Consent':proof,...headers},
      body:JSON.stringify({...sample,accept:true,...values})})
    return {flow,html,url,page,form,submit}
  }
  const approve=async(overrides={},browser={},credentials={})=>{
    const {flow,html,form,submit,page}=await begin(overrides,browser)
    assert.equal(page.status,200)
    assert.match(html,/Use a demo account/)
    assert.match(form,/Sign in and allow access/)
    assert.ok(form.includes(permissions[read]))
    const reply=await submit(credentials)
    assert.equal(reply.status,200)
    assert.equal(reply.headers.has('set-cookie'),false)
    const dest=new URL((await reply.json()).url)
    assert.equal(dest.origin+dest.pathname,redirect)
    assert.equal(dest.searchParams.get('iss'),f.endpoint)
    assert.equal(dest.searchParams.get('state'),flow.params.get('state'))
    const code=dest.searchParams.get('code')
    assert.ok(code)
    const redeem=(changes={})=>f.send(f.metadata.token_endpoint,{method:'POST',body:new URLSearchParams({
      grant_type:'authorization_code',client_id:flow.params.get('client_id'),redirect_uri:redirect,resource:flow.params.get('resource'),code,code_verifier:flow.verifier,...changes})})
    return {redeem,submit}
  }
  const check=async token=>(await f.send(f.metadata.delegated_status_endpoint,{method:'POST',
    headers:{authorization:'Bearer '+token},body:new URLSearchParams({resource})})).json()
  const renew=token=>f.refresh(token,{client_id:directory.client_id})
  const connect=async (login={},overrides={})=>{
    const flow=await approve(overrides,{},login)
    const response=await flow.redeem()
    assert.equal(response.status,200)
    return response.json()
  }
  return {...f,form,row,add,manage,connect,begin,approveReview:approve,check,renew,sample,
    policy:sample?await row(sample.username):undefined}
}

test('reviewer password and explicit consent give delegated access without browser sign-in',async t=>{
  const {approveReview,check,validate,renew,db,headers,user,policy,send,endpoint,issue,list}=await managedFixture(t,{withSample:true})
  const {redeem,submit}=await approveReview()
  const result=await redeem()
  assert.equal(result.status,200)
  const token=await result.json()
  assert.ok(token.refresh_token && !token.id_token)
  assert.equal((await validate(token.access_token)).sub,policy.subject)
  assert.equal((await validate(token.access_token)).scope,offline)
  assert.deepEqual(await check(token.access_token),{active:true,account_type:'reviewer'})
  assert.equal((await submit()).status,403)
  const rotated=await renew(token.refresh_token)
  assert.equal(rotated.status,200)
  const next=await rotated.json()
  assert.deepEqual(await check(next.access_token),{active:true,account_type:'reviewer'})
  assert.deepEqual(await check(token.access_token),{active:false})
  assert.equal((await renew(token.refresh_token)).status,400)
  assert.deepEqual(await check(next.access_token),{active:false})
  const normal=await issue()
  assert.deepEqual(await check(normal.access_token),{active:true,account_type:'user'})
  const directoryUser=await issue({client_id:policy.clientId})
  assert.deepEqual(await check(directoryUser.access_token),{active:true,account_type:'user'})
  assert.equal((await validate(directoryUser.access_token)).sub,user.id)
  const expanded=await approveReview({scope:both+' offline_access'},headers)
  const write=await (await expanded.redeem()).json()
  assert.equal((await validate(write.access_token)).scope,both+' offline_access')
  assert.equal((await validate(write.access_token)).sub,policy.subject)
  assert.deepEqual(await check(directoryUser.access_token),{active:true,account_type:'user'})
  assert.equal((await list()).connections.length,2)
  assert.equal((await (await send(endpoint+'/get-session',{headers})).json()).user.email,user.email)
  assert.equal(await (await send(endpoint+'/get-session')).json(),null)
  assert.equal(await db.prepare('SELECT count(*) n FROM account WHERE userId=?').bind(policy.subject).first('n'),0)
})

test('reviewer access is opt-in and pinned to one signed directory flow',async t=>{
  const {settings,policy,client,begin,send,db,issue,check,admin,register}=await managedFixture(t,{withSample:true})
  const flow=await begin()
  const privateFlow=await begin({client_id:client.client_id})
  assert.doesNotMatch(privateFlow.html,/Use a demo account/)
  assert.equal(privateFlow.page.status,403)
  assert.equal((await send('/review')).status,403)
  assert.equal((await send('/review?client_id='+policy.clientId)).status,403)
  await register(second)
  const other=await (await admin({action:'create',name:'Other',origin:'https://other.example.org',model:'public'})).json()
  for(const [field,value] of Object.entries({redirectUri:redirect+'/',resource:second,websiteClientId:other.client_id,
    passwordHash:'invalid',scopes:JSON.stringify([read]),generation:''})){
    const update=value=>db.prepare('UPDATE reviewer_accounts SET '+field+'=? WHERE subject=?').bind(value,policy.subject).run()
    await update(value)
    assert.equal((await send(flow.url)).status,403,field)
    await update(policy[field])
  }
  const oldConfig=JSON.stringify({...policy,scopes:JSON.parse(policy.scopes)})
  for(const value of ['{',oldConfig]){
    settings.REVIEWER_ACCESS=value
    assert.equal((await send(flow.url)).status,403)
    assert.equal((await admin({action:'reviewer-import'})).status,400)
  }
  delete settings.REVIEWER_ACCESS
  assert.equal((await send(flow.url)).status,403)
  assert.doesNotMatch(await (await send(flow.flow.location)).text(),/Use a demo account/)
  assert.deepEqual(await check((await issue()).access_token),{active:true,account_type:'user'})
  settings.REVIEWER_ACCESS='managed'
  for(const [key,value] of Object.entries({redirect_uri:redirect+'/',state:'changed',scope:both,resource:second,
    code_challenge:pkce().challenge,code_challenge_method:'plain',response_type:'token',exp:'1'})){
    const url=new URL(flow.url)
    url.searchParams.set(key,value)
    assert.equal((await send(url)).status,403,key)
  }
  assert.equal((await send(flow.url+'&client_id='+policy.clientId)).status,403)
  delete settings.INTERACTIVE
  assert.equal((await send(flow.url)).status,403)
  settings.INTERACTIVE={limit:async({key})=>({success:!key.startsWith('reviewer:')})}
  assert.equal((await flow.submit()).status,429)
})

test('reviewer consent rejects wrong credentials, changed requests, cross-origin approval and replay after denial',async t=>{
  const {begin,db,policy}=await managedFixture(t,{withSample:true})
  const {submit,page,flow}=await begin()
  assert.equal(page.headers.get('cache-control'),'no-store')
  assert.equal(page.headers.has('set-cookie'),false)
  assert.equal((await submit({username:'other'})).status,403)
  assert.equal((await submit({password:randomBytes(32).toString('hex')})).status,403)
  assert.equal((await submit({accept:'yes'})).status,403)
  assert.equal((await submit({scope:both})).status,403)
  assert.equal((await submit({},{origin:'https://other.example.org'})).status,403)
  assert.equal((await submit({},{'X-Auth-Consent':''})).status,403)
  assert.equal((await submit({},{},(await begin()).url)).status,403)
  await db.prepare("UPDATE reviewer_accounts SET generation='changed' WHERE subject=?").bind(policy.subject).run()
  assert.equal((await submit()).status,403)
  await db.prepare('UPDATE reviewer_accounts SET generation=? WHERE subject=?').bind(policy.generation,policy.subject).run()
  const refusal=await submit({accept:false,username:undefined,password:undefined})
  assert.equal(refusal.status,200)
  const target=new URL((await refusal.json()).url)
  assert.equal(target.origin+target.pathname,redirect)
  assert.equal(target.searchParams.get('error'),'access_denied')
  assert.equal(target.searchParams.get('state'),flow.params.get('state'))
  assert.equal(target.searchParams.has('code'),false)
  assert.equal((await submit()).status,403)
  assert.equal(await db.prepare('SELECT count(*) n FROM session WHERE userId=?').bind(policy.subject).first('n'),0)
  assert.equal(await db.prepare('SELECT count(*) n FROM delegated_grants').first('n'),0)
})

test('reviewer is never a website or account session and cannot claim private admission',async t=>{
  const {approveReview,begin,db,site,policy,auth,send,endpoint,settings,check}=await managedFixture(t,{withSample:true})
  const {admit}=await import('../src/admission.ts')
  const {makeSignature}=await import('better-auth/crypto')
  const {redeem}=await approveReview({scope:read})
  const issued=await (await redeem()).json()
  assert.ok(issued.access_token && !issued.refresh_token)
  assert.equal(await admit(db,site.client_id,{id:policy.subject,email:'',emailVerified:false}),false)
  const token=await db.prepare('SELECT token FROM session WHERE userId=?').bind(policy.subject).first('token')
  const ctx=await auth.$context
  const cookie=ctx.authCookies.sessionToken.name+'='+encodeURIComponent(token+'.'+await makeSignature(token,settings.BETTER_AUTH_SECRET))
  for(const path of ['/admin','/account/security','/account/connections',endpoint+'/get-session',
    endpoint+'/list-sessions',endpoint+'/passkey/generate-register-options',endpoint+'/oauth2/authorize']){
    assert.equal((await send(path,{headers:{cookie}})).status,403,path)
  }
  await setAccessModel(db,site.client_id,'private')
  assert.deepEqual(await check(issued.access_token),{active:false})
  assert.equal((await (await begin()).submit()).status,403)
})

test('reviewer grants fail closed on policy rotation, revocation, blocking and removal',async t=>{
  const {approveReview,begin,policy,db,check,renew,settings,manage,sample,send,metadata,issue}=await managedFixture(t,{withSample:true})
  const rotate=async()=>{
    const reviewPassword=randomBytes(32).toString('hex')
    assert.equal((await manage(sample,'rotate',{reviewPassword})).status,303)
    sample.password=reviewPassword
  }
  const normal=await issue()
  const pending=await approveReview()
  await rotate()
  assert.equal((await pending.redeem()).status,400)
  const tokens=async()=> (await (await approveReview()).redeem()).json()
  const ended=async token=>{
    assert.deepEqual(await check(token.access_token),{active:false})
    assert.equal((await renew(token.refresh_token)).status,400)
    assert.deepEqual(await check(normal.access_token),{active:true,account_type:'user'})
  }
  const issued=await tokens()
  await rotate()
  await ended(issued)
  const revoked=await tokens()
  assert.ok((await send(metadata.revocation_endpoint,{method:'POST',body:new URLSearchParams({
    client_id:policy.clientId,token:revoked.refresh_token,token_type_hint:'refresh_token'})})).ok)
  await ended(revoked)
  const blocked=await tokens()
  await blockAccount(db,policy.subject)
  assert.equal((await begin()).page.status,403)
  await unblockAccount(db,policy.subject)
  await ended(blocked)
  const removed=await tokens()
  delete settings.REVIEWER_ACCESS
  await ended(removed)
})

test('managed reviewers on one client keep independent sessions, scopes and refresh families',async t=>{
  const {add,row,manage,connect,begin,approveReview,renew,check,validate,db}=await managedFixture(t)
  assert.equal((await begin()).page.status,403)
  const one=await add('first',{scope:read})
  const first=await connect(one)
  const two=await add('second')
  const second=await connect(two,{scope:both+' offline_access'})
  const a=await validate(first.access_token), b=await validate(second.access_token)
  assert.notEqual(a.sub,b.sub)
  assert.equal(a.sub,(await row(one.username)).subject)
  assert.equal(b.sub,(await row(two.username)).subject)
  const active={active:true,account_type:'reviewer'}
  assert.deepEqual(await check(first.access_token),active)
  assert.deepEqual(await check(second.access_token),active)
  const denied=await begin({scope:both})
  assert.equal((await denied.submit(one)).status,403)
  const switched=await begin()
  assert.equal((await switched.submit({...one,password:two.password})).status,403)
  assert.equal((await switched.submit(two)).status,200)
  assert.equal((await switched.submit(one)).status,403)
  assert.deepEqual(await check(first.access_token),active)
  const fresh=await connect(two)
  const rows=await db.prepare("SELECT unixepoch(expiresAt)-unixepoch(createdAt) seconds FROM session WHERE userId=?").bind(b.sub).all()
  assert.ok(rows.results.length && rows.results.every(r=>r.seconds>=899 && r.seconds<=901))
  const oldForm=await begin()
  const generation=(await row(one.username)).generation
  const password=randomBytes(32).toString('hex')
  assert.equal((await manage(one,'rotate',{reviewPassword:password})).status,303)
  assert.equal((await manage(one,'disable',{generation})).status,400)
  assert.equal((await oldForm.submit(one)).status,403)
  assert.equal((await (await begin()).submit(one)).status,403)
  assert.deepEqual(await check(first.access_token),{active:false})
  assert.equal((await renew(first.refresh_token)).status,400)
  const changed={...one,password}
  const next=await connect(changed)
  assert.equal((await validate(next.access_token)).sub,a.sub)
  const pending=await approveReview({}, {},changed)
  assert.equal((await manage(one,'disable')).status,303)
  assert.equal((await pending.redeem()).status,400)
  assert.equal((await (await begin()).submit(changed)).status,403)
  assert.deepEqual(await check(fresh.access_token),active)
  assert.equal((await renew(fresh.refresh_token)).status,200)
})

test('a previous Worker replacing an approval cannot carry over the prior proof',async t=>{
  const {db,approveReview}=await managedFixture(t,{withSample:true})
  await approveReview()
  const grant=()=>db.prepare('SELECT demo_proof FROM delegated_grants').first('demo_proof')
  assert.ok(await grant())
  await db.prepare('UPDATE delegated_grants SET id=id').run()
  assert.ok(await grant())
  // Before 0010 the consent upsert replaced the ID without writing demo_proof.
  await db.prepare('UPDATE delegated_grants SET id=?').bind(crypto.randomUUID()).run()
  assert.equal(await grant(),null)
})

test('previous generation-bound IDs upgrade only on exchange',async t=>{
  const {db,connect,renew,check}=await managedFixture(t,{withSample:true})
  const token=await connect()
  const grant=()=>db.prepare('SELECT id,demo_proof FROM delegated_grants').first()
  const before=await grant()
  assert.ok(before.demo_proof)
  await db.prepare('UPDATE delegated_grants SET demo_proof=NULL').run()
  assert.deepEqual(await check(token.access_token),{active:true,account_type:'reviewer'})
  assert.equal((await grant()).demo_proof,null)
  assert.equal((await renew(token.refresh_token)).status,200)
  assert.deepEqual(await grant(),before)
})

test('a demo proof cannot authorize a replacement grant, even for the same account',async t=>{
  const {db,connect,check,renew,approveReview}=await managedFixture(t,{withSample:true})
  const proof=()=>db.prepare('SELECT demo_proof FROM delegated_grants').first('demo_proof')
  await connect()
  const original=await proof()
  assert.ok(original)
  const replace=()=>db.prepare('UPDATE delegated_grants SET demo_proof=?').bind(original).run()
  const flow=await approveReview()
  assert.notEqual(await proof(),original)
  await replace()
  assert.equal((await flow.redeem()).status,400)
  const token=await connect()
  await replace()
  assert.deepEqual(await check(token.access_token),{active:false})
  assert.equal((await renew(token.refresh_token)).status,400)
})

test('only the exact imported grant survives, with normal renewal and withdrawal',async t=>{
  const {db,policy,connect,check,renew,validate,manage,row,approveReview}=await managedFixture(t,{withSample:true})
  // Model the persisted post-import state without implementing legacy issuance.
  const inherited=crypto.randomUUID()+'.'+randomBytes(32).toString('base64')
  await db.prepare('UPDATE reviewer_accounts SET inheritedGrant=? WHERE subject=?').bind(inherited,policy.subject).run()
  // Seed the ID before token exchange. Replacing an issued ID revokes its refresh family.
  const redeemAs=async id=>{
    const {redeem}=await approveReview()
    await db.prepare('UPDATE delegated_grants SET id=?,demo_proof=NULL WHERE subject=?').bind(id,policy.subject).run()
    return redeem()
  }
  assert.equal((await redeemAs(inherited+'x')).status,400)
  const issued=await redeemAs(inherited)
  assert.equal(issued.status,200)
  const token=await issued.json()
  const grant=()=>db.prepare('SELECT id,family,max_expires,demo_proof FROM delegated_grants WHERE subject=?').bind(policy.subject).first()
  const before=await grant()
  assert.equal(before.id,inherited)
  assert.ok(before.demo_proof)
  // Reproduce an already issued credential from before 0010.
  await db.prepare('UPDATE delegated_grants SET demo_proof=NULL WHERE id=?').bind(inherited).run()
  assert.deepEqual(await check(token.access_token),{active:true,account_type:'reviewer'})
  assert.equal((await grant()).demo_proof,null)
  const rotated=await renew(token.refresh_token)
  assert.equal(rotated.status,200)
  assert.deepEqual(await grant(),before)
  const next=await rotated.json()
  const again=await renew(next.refresh_token)
  assert.equal(again.status,200)
  const newer=await again.json()
  assert.equal((await validate(newer.access_token)).sub,policy.subject)
  assert.deepEqual(await grant(),before)
  // A present but invalid proof must never downgrade to the inherited ID.
  await db.prepare("UPDATE delegated_grants SET demo_proof='invalid' WHERE id=?").bind(inherited).run()
  assert.deepEqual(await check(newer.access_token),{active:false})
  await db.prepare('UPDATE delegated_grants SET demo_proof=? WHERE id=?').bind(before.demo_proof,inherited).run()
  assert.equal((await manage(policy,'disconnect')).status,303)
  assert.equal((await row(policy.username)).inheritedGrant,null)
  assert.deepEqual(await check(newer.access_token),{active:false})
  assert.equal((await renew(newer.refresh_token)).status,400)
  assert.equal((await validate((await connect()).access_token)).sub,policy.subject)
})

test('reviewer operator controls validate the registration and prevent secret exposure',async t=>{
  const {admin,form,settings,send,db,headers,endpoint,add,begin,client,register,check,validate,connect}=await managedFixture(t)
  const screen=async()=> (await send('/admin',{headers})).text()
  const original=await screen()
  assert.ok(!original.includes('reviewer-import') && original.includes('reviewer-create'))
  assert.equal((await admin({action:'reviewer-import'})).status,400)
  const post=fields=>send('/admin',{method:'POST',headers:{...headers,origin:'https://other.example.org'},body:new URLSearchParams(fields)})
  assert.equal((await post(form('bad'))).status,403)
  for(const fields of [{scope:both+' offline_access',offline:'0'},{reviewPassword:'short'},{username:'*'},
    {redirect:redirect+'/'},{scope:'openid'},{resource:second},{client:'unregistered'}]){
    assert.equal((await admin(form('bad',fields))).status,400)
  }
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM reviewer_accounts').first('n')),0)
  const secondClient=await register(second)
  const other=await add('other',{client:secondClient.client_id,resource:second})
  const otherFlow={client_id:secondClient.client_id,resource:second}
  assert.equal((await (await begin()).submit(other)).status,403)
  assert.equal((await (await begin(otherFlow)).submit()).status,403)
  const token=await connect(other,otherFlow)
  assert.equal((await validate(token.access_token,second)).aud,second)
  assert.deepEqual(await check(token.access_token),{active:false})
  assert.equal((await begin({client_id:client.client_id})).page.status,403)
  assert.equal((await admin(form('OTHER'))).status,400)
  const rendered=await screen()
  assert.ok(rendered.includes('reviewer-disable') && !rendered.includes(other.password))
  assert.ok(!rendered.includes((await db.prepare('SELECT passwordHash FROM reviewer_accounts').first('passwordHash'))))
  assert.equal((await send(endpoint+'/approveDemo',{method:'POST',headers})).status,404)
  delete settings.REVIEWER_ACCESS
  assert.equal((await begin(otherFlow)).page.status,403)
  assert.equal((await admin(form('bad'))).status,400)
  assert.ok(!(await screen()).includes('reviewer-create'))
})

test('demo provisioning requires a separate restricted grant and never permits website access',async t=>{
  const {db,site,admin,manage,add,row,check,connect,begin,renew,headers,send}=await managedFixture(t)
  const website=site.client_id
  await setAccessModel(db,website,'private')
  const login=await add('restricted',{label:'QA <team>'})
  const {subject}=await row(login.username)
  const user=await db.prepare('SELECT id,email,emailVerified FROM user WHERE id=?').bind(subject).first()
  assert.deepEqual(user,{id:subject,email:subject+'@review.invalid',emailVerified:0})
  const dashboard=await (await send('/admin',{headers})).text()
  assert.ok(dashboard.includes('QA &lt;team&gt;') && dashboard.includes('Needs approval'))
  assert.ok(dashboard.includes('reviewer-grant') && dashboard.includes(subject))
  assert.equal((await begin()).page.status,403)
  assert.equal((await manage(login,'grant',{website,resource:second})).status,400)
  assert.equal((await admin({action:'grant',target:subject,client:website})).status,400)
  assert.equal((await manage(login,'grant',{resource,website:'different'})).status,400)
  await blockAccount(db,subject)
  assert.equal((await manage(login,'grant',{resource,website})).status,400)
  await unblockAccount(db,subject)
  assert.equal((await manage(login,'grant',{resource,website})).status,303)
  const {admit}=await import('../src/admission.ts')
  assert.equal(await admit(db,website,user),false)
  const token=await connect(login)
  assert.deepEqual(await check(token.access_token),{active:true,account_type:'reviewer'})
  assert.equal((await admin({action:'revoke',client:website,target:subject})).status,303)
  assert.deepEqual(await check(token.access_token),{active:false})
  assert.equal((await renew(token.refresh_token)).status,400)
  for(const mode of ['invite','request']){
    await setAccessModel(db,website,mode)
    assert.equal((await (await begin()).submit(login)).status,403)
    assert.equal((await manage(login,'grant',{resource,website})).status,303)
    assert.ok((await connect(login)).access_token)
    await revokeAccess(db,website,subject)
  }
  assert.equal(await db.prepare('SELECT count(*) n FROM app_access_requests WHERE subject=?').bind(subject).first('n'),0)
  await assert.rejects(db.prepare("INSERT INTO account(id,userId,providerId,accountId,createdAt,updatedAt) VALUES('a',?,'google','test',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").bind(subject).run(),/cannot link providers/)
  await assert.rejects(db.prepare("INSERT INTO passkey(id,userId,publicKey,credentialID,counter,deviceType,backedUp) VALUES('p',?,'test','test',0,'test',0)").bind(subject).run(),/cannot enroll passkeys/)
})

test('retired or remapped resources cannot accept demo account grants',async t=>{
  const {db,site,settings,manage,add,headers,send}=await managedFixture(t)
  const website=site.client_id
  await setAccessModel(db,website,'private')
  const login=await add('retired')
  const unavailable=async()=>{
    const page=await (await send('/admin',{headers})).text()
    assert.match(page,/retired · [^<]+<em>Unavailable<\/em>/)
    assert.ok(!page.includes('reviewer-grant'))
    assert.equal((await manage(login,'grant',{resource,website})).status,400)
  }
  await db.prepare('UPDATE oauthResource SET disabled=1 WHERE identifier=?').bind(resource).run()
  await unavailable()
  await db.prepare('UPDATE oauthResource SET disabled=0 WHERE identifier=?').bind(resource).run()
  settings.DELEGATED_APIS[0]={...settings.DELEGATED_APIS[0],websiteClientId:'another-website'}
  await unavailable()
  settings.DELEGATED_APIS.shift()
  await unavailable()
})

test('demo disconnect ends the current connection and invalidates open forms without changing credentials',async t=>{
  const {connect,manage,approveReview,check,add,renew,begin,row,db}=await managedFixture(t)
  const login=await add('temporary')
  const before=await row(login.username)
  const token=await connect(login)
  const open=await begin()
  assert.equal((await manage(login,'disconnect')).status,303)
  assert.deepEqual(await check(token.access_token),{active:false})
  assert.equal((await renew(token.refresh_token)).status,400)
  assert.equal((await open.submit(login)).status,403)
  assert.equal((await row(login.username)).passwordHash,before.passwordHash)
  assert.equal(await db.prepare("SELECT count(*) n FROM audit WHERE event='demo.disconnected' AND subject=?").bind(before.subject).first('n'),1)
  const pending=await approveReview({}, {},login)
  assert.equal((await manage(login,'disconnect')).status,303)
  assert.equal((await pending.redeem()).status,400)
  assert.ok((await connect(login)).access_token)
})

test('demo account expiry is enforced without cleanup and rotation cannot revive an old connection',async t=>{
  const {admin,form,add,begin,connect,row,manage,check,renew,issue}=await managedFixture(t)
  for(const fields of [{expires:'2020-01-01'},{expires:'2099-02-29'},{expires:'bad'},{label:'x'.repeat(81)}])
    assert.equal((await admin(form('invalid',fields))).status,400)
  const day=new Date(Date.now()+86400000).toISOString().slice(0,10)
  const login=await add('bounded',{expires:day})
  const {expiresAt}=await row(login.username)
  assert.equal(expiresAt,Date.parse(day+'T00:00:00Z')/1000)
  const token=await connect(login)
  const normal=await issue()
  const clock=t.mock.method(Date,'now',()=>expiresAt*1000)
  try{
    assert.deepEqual(await check(token.access_token),{active:false})
    assert.deepEqual(await check(normal.access_token),{active:true,account_type:'user'})
    assert.equal((await renew(token.refresh_token)).status,400)
  }finally{clock.mock.restore()}
  const password=randomBytes(32).toString('hex')
  assert.equal((await manage(login,'rotate',{reviewPassword:password})).status,303)
  assert.equal((await row(login.username)).expiresAt,expiresAt)
  assert.equal((await manage(login,'rotate',{reviewPassword:password,expires:''})).status,303)
  assert.equal((await row(login.username)).expiresAt,null)
  assert.deepEqual(await check(token.access_token),{active:false})
  assert.equal((await (await begin()).submit(login)).status,403)
  assert.ok((await connect({...login,password})).access_token)
})

test('isolated live demo mode never offers or honors managed credentials even with production settings present',async t=>{
  const {settings,add,begin,connect,check,admin,form,headers,send}=await managedFixture(t)
  const login=await add('isolated')
  const token=await connect(login)
  const pending=await begin()
  for(const mode of ['setup','public','paused']){
    settings.DEMO_MODE=mode
    const response=await send(pending.url)
    assert.equal(response.status,403)
    assert.equal((await pending.submit(login)).status,403)
    assert.equal((await admin(form('new-demo'))).status,400)
    assert.doesNotMatch(await (await send('/admin',{headers})).text(),/reviewer-create/)
    assert.equal((await send('/api/auth/oauth2/status',{method:'POST',
      headers:{authorization:'Bearer '+token.access_token},body:new URLSearchParams({resource})})).status,400)
  }
  delete settings.DEMO_MODE
  assert.deepEqual(await check(token.access_token),{active:true,account_type:'reviewer'})
})
