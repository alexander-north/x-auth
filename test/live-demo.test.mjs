import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Miniflare} from 'miniflare'
import {randomBytes} from 'node:crypto'
import {active,cleanupDemo,resetDemo} from '../examples/live/maintenance.ts'
import {createAuth} from '../src/auth.ts'
import {renderPage} from '../src/ui.ts'
import app from '../examples/live/app.ts'

const ORIGIN='https://demo.example.org'
const secret=()=>randomBytes(32).toString('base64url')

test('visitor consent and account lifetime are strictly demo-local',async t=>{
  const DB=await database(t)
  for(const path of ['migrations/0001_identity','migrations/0002_admission','migrations/0003_passkeys','migrations/0004_operations','migrations/0005_account_controls','examples/live/schema']){
    const sql=readFileSync(new URL('../'+path+'.sql',import.meta.url),'utf8').replaceAll('\r','')
    const chunks=sql.split(/;\n+(?=CREATE |DROP |INSERT |$)/i).filter(s=>s.trim())
    await DB.batch(chunks.map(sql=>DB.prepare(sql)))
  }
  const now=new Date(), issued=Math.floor(+now/1000)
  const env={DB,ORIGIN,ADMIN_USER_ID:'operator'}
  const run=(sql,...args)=>DB.prepare(sql).bind(...args).run()
  await run('INSERT INTO demo_origin VALUES(?)',ORIGIN)
  for(const id of ['operator','visitor','inactive','owner','reviewer_reserved']){
    await run(`INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt) VALUES(?,?,?,1,datetime('now'),datetime('now'))`,id,id,id+'@example.org')
  }
  await run("INSERT INTO oauthClient(id,clientId,userId,redirectUris) VALUES('a','a','owner','[]')")
  await run("INSERT INTO oauthConsent(id,clientId,userId,scopes,createdAt,updatedAt) VALUES('t','a','visitor','[]',datetime('now'),datetime('now'))")
  await run("UPDATE demo_visits SET active=1")
  await run("INSERT INTO session(id,userId,token,createdAt,updatedAt,expiresAt) VALUES('s','visitor','x',datetime('now'),datetime('now'),datetime('now','+1 hour'))")
  await run("INSERT INTO audit(at,event) VALUES(1,'old')")
  await assert.rejects(cleanupDemo({...env,ORIGIN:'https://unrelated.example'},now))
  await assert.rejects(cleanupDemo({...env,ADMIN_USER_ID:'missing'},now))
  assert.equal(await active(env,'reviewer_reserved',issued),false)
  assert.ok(await active(env,'inactive',issued))
  await cleanupDemo(env,now)
  assert.equal(await active(env,'inactive',issued),false)
  for(const id of ['operator','owner','visitor'])assert.ok(await active(env,id,issued))
  assert.equal(await DB.prepare("SELECT 1 FROM audit WHERE event='old'").first(),null)
  assert.equal(await DB.prepare("SELECT 1 FROM operations WHERE job='backup'").first(),null)
  await run("INSERT INTO blocked_accounts(subject) VALUES('visitor')")
  assert.equal(await active(env,'visitor',issued),false)
  await run("DELETE FROM blocked_accounts WHERE subject='visitor'")
  await resetDemo(DB,'visitor')
  assert.equal(await active(env,'visitor',issued),false)
  assert.equal(await active(env,'visitor',issued+60),true)
  for(const table of ['session','oauthConsent'])assert.equal(await DB.prepare('SELECT 1 FROM '+table).first(),null)
  assert.ok(await active(env,'operator',issued))
  await run("DELETE FROM user WHERE id='visitor'")
  assert.equal(await active(env,'visitor',issued+60),false)
})

async function database(t){
  const mf=new Miniflare({cf:false,workers:[{config:{
    name:'isolated',compatibilityDate:'2026-04-01',
    manifest:{mainModule:'test.mjs',modules:{'test.mjs':{type:'esm',contents:'export default {}'}}},
    env:{DB:{type:'d1',id:'DB'}}
  }}]})
  t.after(()=>mf.dispose())
  return await mf.getD1Database('DB')
}

test('setup admits only a verified operator, and demo policies do not affect normal issuers',async t=>{
  const DB=await database(t)
  const auth=async mode=>{
    const instance=createAuth({ORIGIN,DEMO_MODE:mode,SUPPORT_EMAIL:'op@example.org',GOOGLE_CLIENT_ID:'demo',
    GOOGLE_CLIENT_SECRET:secret(),BETTER_AUTH_SECRET:secret()},DB)
    await instance.$context
    return instance.options
  }
  const signup=(await auth('setup')).databaseHooks.user.create.before
  assert.equal(await signup({email:'guest@example.org',emailVerified:true}),false)
  assert.equal(await signup({email:'op@example.org',emailVerified:false}),false)
  assert.notEqual(await signup({email:'op@example.org',emailVerified:true}),false)
  assert.equal((await auth('public')).session.expiresIn,1800)
  assert.equal((await auth(undefined)).session.expiresIn,604800)
  const privacy=renderPage('/privacy',{demo:true})
  assert.match(privacy,/seven days/)
  assert.doesNotMatch(privacy,/12 months/)
  assert.match(renderPage('/account',{demo:true}),/demo-reset/)
  assert.doesNotMatch(renderPage('/account'),/demo-reset/)
})

test('demo clients omit the diagnostic session endpoint and refuse unexpected hosts',async()=>{
  const env={ISSUER:ORIGIN+'/api/auth',APP:'workspace',APP_ORIGIN:'https://workspace.example.org',
    OTHER_ORIGIN:'https://analytics.example.org',CLIENT_ID:'fixture',CLIENT_SECRET:secret(),SESSION_SECRET:secret(),
    REQUESTS:{limit:async()=>({success:true})}}
  const get=path=>app.fetch(new Request(env.APP_ORIGIN+path),env)
  assert.equal((await get('/me')).status,404)
  assert.equal((await app.fetch(new Request(ORIGIN),env)).status,403)
  const home=await get('/')
  assert.match(home.headers.get('strict-transport-security'),/max-age=31536000/)
  assert.match(await home.text(),/Signed out/)
})
