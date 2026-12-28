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

test('0009 through 0011 preserve demo identities and refuse cleanup with pending grants',async()=>{
  const {DatabaseSync}=await import('node:sqlite')
  const db=new DatabaseSync(':memory:')
  const apply=file=>db.exec(readFileSync(new URL('../migrations/'+file+'.sql',import.meta.url),'utf8'))
  try{
    for(const file of ['0001_identity','0002_admission','0003_passkeys','0004_operations','0005_account_controls',
      '0006_delegation','0007_delegated_refresh','0008_reviewers']) apply(file)
    const live='reviewer_'+'1'.repeat(32),unused='reviewer_'+'2'.repeat(32)
    db.exec(`INSERT INTO app_access_models VALUES('web','private');
      INSERT INTO oauthClient(id,clientId,redirectUris) VALUES('app','app','[]');
      INSERT INTO oauthResource(id,identifier,name) VALUES('api','https://api.example.org','API');
      INSERT INTO oauthClientResource(id,clientId,resourceId) VALUES('link','app','https://api.example.org');`)
    db.prepare(`INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt)
      VALUES(?,'Existing',?,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`).run(live,live+'@review.invalid')
    db.prepare("INSERT INTO app_subject_grants VALUES('web',?)").run(live)
    db.prepare(`INSERT INTO delegated_grants(id,link_id,website,subject,scope,token_hash,expires,family,refresh_hash)
      VALUES('grant','link','web',?,'read offline_access','access',unixepoch()+600,'family','refresh')`).run(live)
    for(const subject of [live,unused]){
      db.prepare(`INSERT INTO reviewer_accounts
        VALUES(?,?,?,'app','web','https://api.example.org','https://example.org/callback','["read"]','generation',?,?)`)
        .run(subject,subject,subject===live?'fixture':'',subject===live?'grant':null,Number(subject===unused))
    }
    const snapshot=()=>['app_subject_grants','delegated_grants','session','account'].map(t=>db.prepare('SELECT * FROM '+t).all())
    const before=snapshot()
    apply('0009_demo_accounts')
    assert.deepEqual(snapshot(),before)
    assert.equal(db.prepare('SELECT name FROM user WHERE id=?').get(live).name,'Existing')
    assert.equal(db.prepare('SELECT emailVerified FROM user WHERE id=?').get(unused).emailVerified,0)
    const rows=db.prepare('SELECT * FROM reviewer_accounts ORDER BY subject').all()
    assert.equal(rows[0].inheritedGrant,'grant')
    assert.equal(rows[0].passwordHash,'fixture')
    assert.equal(rows[0].expiresAt,null)
    assert.equal(rows[1].disabled,1)
    apply('0010_demo_proof')
    db.exec("UPDATE delegated_grants SET max_expires=unixepoch()+3600")
    const migrate=()=>db.exec('BEGIN;'+readFileSync(new URL('../migrations/0011_retire_inherited_grant.sql',import.meta.url),'utf8')+'COMMIT;')
    assert.throws(migrate,/CHECK constraint failed/)
    db.exec('ROLLBACK')
    assert.equal(db.prepare('SELECT inheritedGrant FROM reviewer_accounts WHERE subject=?').get(live).inheritedGrant,'grant')
    db.prepare('UPDATE delegated_grants SET demo_proof=?').run('a'.repeat(44))
    const proven=snapshot()
    migrate()
    assert.deepEqual(snapshot(),proven)
    assert.equal(db.prepare("SELECT count(*) n FROM pragma_table_info('reviewer_accounts') WHERE name='inheritedGrant'").get().n,0)
    assert.equal(db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name IN ('delegated_previous_writer','demo_proof_migration_guard')").get().n,0)
    db.prepare('UPDATE reviewer_accounts SET generation=? WHERE subject=?').run('next',live)
    assert.equal(db.prepare('SELECT count(*) n FROM delegated_grants').get().n,0)
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[])
  }finally{db.close()}
})
