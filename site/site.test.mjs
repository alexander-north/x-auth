import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync,existsSync} from 'node:fs'
import {sandbox} from './sandbox.mjs'

test('demo keeps sign-in, grant decisions and encrypted app sessions separate',async()=>{
  const demo=sandbox()
  assert.equal(demo.active(),false)
  await assert.rejects(demo.open('a',true))
  demo.identify()
  await demo.open('a',true)
  assert.equal(demo.signedIn('a'),true)
  assert.equal(demo.needsConsent('b'),true)
  await assert.rejects(demo.open('b'))
  assert.equal(demo.signedIn('b'),false)
  await demo.open('b',true)
  demo.logout('a')
  assert.equal(demo.signedIn('a'),false)
  assert.equal(demo.signedIn('b'),true)
  assert.equal(demo.active(),true)
  await demo.open('a')
  demo.end()
  assert.equal(demo.active(),false)
  assert.equal(demo.signedIn('a'),true)
  assert.equal(demo.signedIn('b'),true)
  assert.equal(sandbox().signedIn('b'),false)
  assert.equal(sandbox().needsConsent('a'),true)
})

test('static pages link to existing local files and section IDs',()=>{
  const file=path=>new URL('./dist'+path+(path.endsWith('/')?'index.html':''),import.meta.url)
  for(const page of ['/','/architecture/','/docs/','/404.html']){
    const html=readFileSync(file(page),'utf8')
    assert.ok(!/="undefined"|<iframe|<form\b/.test(html),page)
    for(const [,ref] of html.matchAll(/(?:src|href)="([^"]+)"/g)){
      const url=new URL(ref,'https://project.example'+page)
      if(url.hostname!=='project.example'){
        assert.equal(url.protocol,'https:')
        continue
      }
      const target=file(url.pathname)
      assert.ok(existsSync(target),ref)
      if(url.hash)assert.ok(readFileSync(target,'utf8').includes('id="'+url.hash.slice(1)+'"'),ref)
    }
  }
  const config=JSON.parse(readFileSync(new URL('wrangler.jsonc',import.meta.url)))
  assert.deepEqual(Object.keys(config).sort(),['assets','compatibility_date','name','preview_urls','workers_dev'])
  const policy=readFileSync(new URL('public/_headers',import.meta.url),'utf8')
  assert.match(policy,/default-src 'none'/)
  assert.match(policy,/Strict-Transport-Security: max-age=31536000/)
  assert.doesNotMatch(policy,/connect-src|unsafe-inline/)
})
