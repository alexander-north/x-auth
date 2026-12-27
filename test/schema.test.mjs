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

test('0006 upgrades populated 0005 without granting API access or changing website credentials',async()=>{
  const {DatabaseSync}=await import('node:sqlite')
  const db=new DatabaseSync(':memory:')
  const apply=file=>db.exec(readFileSync(new URL('../migrations/'+file+'.sql',import.meta.url),'utf8'))
  try{
    for(const file of ['0001_identity','0002_admission','0003_passkeys','0004_operations','0005_account_controls']) apply(file)
    db.exec(`INSERT INTO user(id,email,emailVerified,name,createdAt,updatedAt)
        VALUES('alice','alice@example.org',1,'Alice',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);
      INSERT INTO session(id,userId,token,createdAt,updatedAt,expiresAt)
        VALUES('s','alice','fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,datetime('now','+1 day'));
      INSERT INTO oauthClient(id,clientId,clientSecret,redirectUris) VALUES('c','site','fixture','[]');
      INSERT INTO app_access_models VALUES('site','private');
      INSERT INTO app_subject_grants VALUES('site','alice');
      INSERT INTO oauthConsent(id,clientId,userId,scopes,createdAt,updatedAt) VALUES('ok','site','alice','["openid"]',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);`)
    const read=table=>db.prepare('SELECT * FROM '+table).all()
    const tables=['user','session','oauthClient','oauthConsent','app_access_models','app_subject_grants']
    const before=tables.map(read)
    apply('0006_delegation')
    assert.deepEqual(tables.map(read),before)
    for(const table of ['delegated_grants','delegated_decisions','oauthClientResource']) assert.deepEqual(read(table),[])
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[])
  }finally{db.close()}
})
