import {Miniflare,convertV4MiniflareOptions} from 'miniflare'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'
import {hashPassword} from 'better-auth/crypto'
const resource='https://cookbook.example.com/api/mcp',redirectUri='https://client.example.org/connect',scope='recipes.read'
const password=randomBytes(32).toString('base64url')
const policy={clientId:'directory',resource,redirectUri,websiteClientId:'site',scopes:[scope],
  subject:'reviewer_'+randomBytes(16).toString('hex'),username:'sample',passwordHash:await hashPassword(password)}
const DELEGATED_APIS=[{resource,websiteClientId:'site',name:'Recipes',permissions:{[scope]:'Read recipes'}}]
const ORIGIN='https://auth.example.com'
const mf=new Miniflare(convertV4MiniflareOptions({modules:true,scriptPath:'.wrangler/smoke/index.js',compatibilityDate:'2026-04-01',compatibilityFlags:['nodejs_compat'],cf:false,
  d1Databases:['DB'],ratelimits:{INTERACTIVE:{namespace_id:'1002',simple:{limit:20,period:60}}},
  bindings:{ORIGIN,DELEGATED_APIS,REVIEWER_ACCESS:'managed',BETTER_AUTH_SECRET:crypto.randomUUID()+crypto.randomUUID(),GOOGLE_CLIENT_ID:'fixture',GOOGLE_CLIENT_SECRET:'fixture'}}))
try {
 const db=await mf.getD1Database('DB')
 for(const file of ['0001_identity','0002_admission','0003_passkeys','0004_operations','0005_account_controls','0006_delegation','0007_delegated_refresh','0008_reviewers','0009_demo_accounts','0010_demo_proof','0011_retire_inherited_grant']){
  const sql=readFileSync('migrations/'+file+'.sql','utf8')
  await db.batch(sql.split(file>='0004'?/;\r?\n(?=CREATE |ALTER |UPDATE |DROP |INSERT |$)/:';').filter(stmt=>stmt.trim()).map(stmt=>db.prepare(stmt)))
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

 // Exercise the deployed bundle's password verifier and provider cookies in workerd.
 await db.batch([
   db.prepare("INSERT INTO oauthClient(id,clientId,name,redirectUris) VALUES ('site','site','Site','[]')"),
   db.prepare("INSERT INTO app_access_models VALUES('site','public')"),
   db.prepare(`INSERT INTO oauthClient(id,clientId,name,redirectUris,scopes,tokenEndpointAuthMethod,grantTypes,responseTypes,requirePKCE,subjectType)
     VALUES ('directory','directory','Directory',?,?,'none','["authorization_code"]','["code"]',1,'public')`)
     .bind(JSON.stringify([redirectUri]),JSON.stringify([scope])),
   db.prepare("INSERT INTO oauthResource(id,identifier,name,accessTokenTtl,signingAlgorithm) VALUES('api',?,'Recipes',300,'RS256')").bind(resource),
   db.prepare("INSERT INTO oauthClientResource(id,clientId,resourceId,metadata) VALUES('link','directory',?,?)")
     .bind(resource,JSON.stringify({website:'site'})),
   db.prepare(`INSERT INTO reviewer_accounts
     (subject,username,passwordHash,clientId,websiteClientId,resource,redirectUri,scopes,generation)
     VALUES(?,?,?,?,?,?,?,?,?)`)
     .bind(policy.subject,policy.username,policy.passwordHash,policy.clientId,policy.websiteClientId,
       resource,redirectUri,JSON.stringify(policy.scopes),crypto.randomUUID())
 ])
 const send=(path,init={})=>mf.dispatchFetch(new URL(path,ORIGIN).href,{...init,redirect:'manual'})
 const verifier=randomBytes(32).toString('base64url')
 const params=new URLSearchParams({client_id:'directory',resource,redirect_uri:redirectUri,scope,state:crypto.randomUUID(),
   response_type:'code',code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'})
 const start=await send('/api/auth/oauth2/authorize?'+params,{headers:{accept:'text/html'}})
 const login=new URL(start.headers.get('location')??(await start.json()).url,ORIGIN)
 assert.equal(login.pathname,'/login')
 const html=await (await send(login)).text()
 const review=html.match(/href="(\/review\?[^"]+)"/)?.[1]?.replaceAll('&amp;','&')
 assert.ok(review)
 const proof=(await (await send(review)).text()).match(/data-proof="([^"]+)"/)?.[1]
 assert.ok(proof)
 const approved=await send(review,{method:'POST',headers:{origin:ORIGIN,'content-type':'application/json','X-Auth-Consent':proof},
   body:JSON.stringify({accept:true,username:policy.username,password})})
 assert.equal(approved.status,200)
 assert.equal(approved.headers.has('set-cookie'),false)
 const code=new URL((await approved.json()).url).searchParams.get('code')
 assert.ok(code)
 const exchange=await send('/api/auth/oauth2/token',{method:'POST',body:new URLSearchParams({
   grant_type:'authorization_code',client_id:'directory',redirect_uri:redirectUri,resource,code,code_verifier:verifier})})
 assert.equal(exchange.status,200)
 const issued=await exchange.json()
 assert.ok(issued.access_token && !issued.refresh_token)
 const status=await send('/api/auth/oauth2/status',{method:'POST',headers:{authorization:'Bearer '+issued.access_token},
   body:new URLSearchParams({resource})})
 assert.deepEqual(await status.json(),{active:true,account_type:'reviewer'})
 console.log('Reviewer consent and delegated status verified with a disposable account')
}finally {await mf.dispose()}
