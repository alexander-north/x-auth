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
  const register=async (api,method='none')=>{
    const res=await admin({action:'delegate',resource:api,name:'Example Assistant',redirect,method,scope:both})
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
  const list=async(own=headers)=>(await send('/account/connections',{headers:{...own,'X-XAuth':'1'}})).json()
  const revoke=(data,own=headers)=>send('/account/connections',{method:'POST',headers:{...own,'X-XAuth':'1','content-type':'application/json'},
    body:JSON.stringify({session:data.session,id:data.connections[0].id})})
  const validate=(token,api=resource,skew=0)=>oauth.validateJwtAccessToken(metadata,
    new Request(api,{headers:{authorization:'Bearer '+token}}),api,
    {signingAlgorithms:['RS256'],[oauth.clockTolerance]:0,[oauth.clockSkew]:skew,[oauth.customFetch]:send})
  return {...f,settings,send,admin,site,client,metadata,register,start,consent,approve,issue,status,list,revoke,validate}
}

test('API-only code, discovery, signature and current connection',async t=>{
  const {send,metadata,client,endpoint,user,approve,status,validate,list,revoke}=await issuer(t)
  assert.equal(metadata.issuer,endpoint)
  assert.equal(metadata.jwks_uri,endpoint+'/jwks')
  assert.equal(metadata.registration_endpoint,undefined)
  assert.deepEqual(metadata.code_challenge_methods_supported,['S256'])
  assert.deepEqual(metadata.scopes_supported,Object.keys(permissions))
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
  const flow=await start({scope:both},{})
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
