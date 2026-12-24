// Read only. Load into an isolated in-memory inventory with no production write path.
import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {inventory} from './maintenance.ts'

export async function inspect({month,payload},pkcs8){
  const e=JSON.parse(payload)
  if(e.version!==1 || !/^\d{4}-\d{2}$/.test(month)) throw Error('Unexpected snapshot format')
  const rsa=await crypto.subtle.importKey('pkcs8',pkcs8,{name:'RSA-OAEP',hash:'SHA-256'},false,['unwrapKey'])
  const key=await crypto.subtle.unwrapKey('raw',Buffer.from(e.key,'base64'),rsa,'RSA-OAEP','AES-GCM',false,['decrypt'])
  const additionalData=new TextEncoder().encode('x-auth/v1/'+month)
  const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv:Buffer.from(e.iv,'base64'),additionalData},key,Buffer.from(e.body,'base64'))
  const data=JSON.parse(new TextDecoder().decode(bytes))
  const db=new DatabaseSync(':memory:')
  try{
    const counts={}
    for(const [table,cols] of Object.entries(inventory)){
      db.exec('CREATE TABLE '+table+' ('+cols+')')
      const names=cols.split(',')
      const stmt=db.prepare('INSERT INTO '+table+' VALUES ('+names.map(()=>'?').join(',')+')')
      // Snapshots written before migration 0005 have no list of blocked accounts.
      const rows=data[table]??(table==='blocked_accounts'?[]:undefined)
      for(const row of rows) stmt.run(...names.map(k=>row[k]))
      counts[table]=db.prepare('SELECT count(*) n FROM '+table).get().n
    }
    for(const [table,col,ref,id] of [
      ['oauthClient','userId','user','id'],['app_email_invites','subject','user','id'],
      ['blocked_accounts','subject','user','id'],
      ['account','userId','user','id'],['app_subject_grants','subject','user','id'],
      ['app_access_models','client_id','oauthClient','clientId'],
      ['app_subject_grants','client_id','app_access_models','client_id'],
      ['app_email_invites','client_id','app_access_models','client_id']
    ]) if(db.prepare('SELECT 1 FROM '+table+' WHERE '+col+' NOT IN (SELECT '+id+' FROM '+ref+')').get()) throw Error('Unresolved reference')
    return {month,counts}
  }finally{db.close()}
}
if(import.meta.main){
  try{
    const [result]=JSON.parse(readFileSync(0,'utf8').replace(/^\uFEFF/,''))
    const key=execFileSync('pwsh.exe',['-NoProfile','-Command',String.raw`
      $ErrorActionPreference='Stop'
      $dir=if ($env:XAUTH_RECOVERY_DIR) { $env:XAUTH_RECOVERY_DIR } else { Join-Path $env:LOCALAPPDATA 'XAuthRecovery' }
      $p=Join-Path $dir 'recovery.dpapi'
      [Console]::OpenStandardOutput().Write([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($p),$null,'CurrentUser'))`])
    console.log(await inspect(result.results[0],key))
  }catch{console.error('Recovery rehearsal failed. Check key, backup and format.'); process.exitCode=1}
}
