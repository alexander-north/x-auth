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

test('0007 and 0008 preserve existing one-shot approvals and cannot promote them to offline access',async()=>{
  const {DatabaseSync}=await import('node:sqlite')
  const db=new DatabaseSync(':memory:')
  const apply=file=>db.exec(readFileSync(new URL('../migrations/'+file+'.sql',import.meta.url),'utf8'))
  try{
    for(const file of ['0001_identity','0002_admission','0003_passkeys','0004_operations','0005_account_controls','0006_delegation']) apply(file)
    db.exec(`INSERT INTO user(id,email,emailVerified,name,createdAt,updatedAt)
        VALUES('subject','cook@example.org',1,'Cook',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);
      INSERT INTO session(id,userId,token,createdAt,updatedAt,expiresAt)
        VALUES('s','subject','fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,datetime('now','+1 day'));
      INSERT INTO app_access_models VALUES('web','public');
      INSERT INTO oauthClient(id,clientId,redirectUris) VALUES('assistant','assistant','[]');
      INSERT INTO oauthResource(id,identifier,name) VALUES('api','https://api.example.org','API');
      INSERT INTO oauthClientResource(id,clientId,resourceId) VALUES('link','assistant','https://api.example.org');
      INSERT INTO delegated_grants(id,link_id,website,subject,session_id,scope,token_hash,expires)
        VALUES('existing','link','web','subject','s','recipes.read','fixture-hash',unixepoch()+300);`)
    apply('0007_delegated_refresh')
    const row=db.prepare('SELECT * FROM delegated_grants').get()
    assert.equal(row.access_expires,row.expires)
    assert.equal(row.token_hash,'fixture-hash')
    assert.equal(row.refresh_hash,null)
    assert.equal(row.family,null)
    assert.equal(row.session_id,'s')
    apply('0008_reviewers')
    assert.deepEqual(db.prepare('SELECT * FROM delegated_grants').get(),row)
    assert.equal(db.prepare('SELECT count(*) n FROM reviewer_accounts').get().n,0)
    db.exec('DELETE FROM session')
    assert.equal(db.prepare('SELECT count(*) n FROM delegated_grants').get().n,0)
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[])
  }finally{db.close()}
})
