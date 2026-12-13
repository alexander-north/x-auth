import {readFileSync} from 'node:fs'
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {schema} from '../scripts/schema.mjs'
test('fresh database includes provider and identity tables',async()=>{
  const sql=await schema()
  assert.match(sql,/oauthClient/i)
  assert.match(sql,/session/i)
  const committed=readFileSync(new URL('../migrations/0001_identity.sql',import.meta.url),'utf8')
  const extra=readFileSync(new URL('../migrations/0003_passkeys.sql',import.meta.url),'utf8')
  const statements=s=>s.split(';').map(line=>line.trim()).filter(Boolean).sort()
  assert.deepEqual(statements(committed+extra),statements(sql))
})
