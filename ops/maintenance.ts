interface Bindings { DB:D1Database; ARCHIVE:D1Database; PUBLIC_KEY:string }

// Recovery inventory only. Credentials, signing keys, sessions, tokens, approvals
// and passkeys must be re-established, never restored on a schedule.
export const inventory={
  user:'id,name,email,emailVerified,image,createdAt,updatedAt',
  account:'id,accountId,providerId,userId,createdAt,updatedAt',
  oauthClient:'id,clientId,name,userId,redirectUris,disabled,scopes,tokenEndpointAuthMethod,grantTypes,responseTypes,requirePKCE',
  app_access_models:'client_id,model',
  app_subject_grants:'client_id,subject',
  app_email_invites:'client_id,email,subject,revoked_at',
  blocked_accounts:'subject'
}

const encode=(a:ArrayBuffer|Uint8Array)=>{
  const bytes=new Uint8Array(a)
  let s=''
  for(let i=0;i<bytes.length;i+=8192) s+=String.fromCharCode(...bytes.subarray(i,i+8192))
  return btoa(s)
}
export async function seal(data:unknown,month:string,publicKey:string){
  const rsa=await crypto.subtle.importKey('spki',Uint8Array.from(atob(publicKey),c=>c.charCodeAt(0)),
    {name:'RSA-OAEP',hash:'SHA-256'},false,['wrapKey'])
  const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt'])
  const wrapped=await crypto.subtle.wrapKey('raw',key,rsa,'RSA-OAEP')
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const bytes=new TextEncoder().encode(JSON.stringify(data))
  if(bytes.length>1200000) throw Error('Inventory exceeds single-row budget')
  const additionalData=new TextEncoder().encode('x-auth/v1/'+month)
  const body=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,bytes)
  return JSON.stringify({version:1,iv:encode(iv),key:encode(wrapped),body:encode(body)})
}

async function snapshot({DB,ARCHIVE,PUBLIC_KEY}:Bindings,now:Date){
  const month=now.toISOString().slice(0,7)
  const find=()=>ARCHIVE.prepare('SELECT created FROM snapshots WHERE month=?').bind(month).first<number>('created')
  let created=await find()
  if(!created){
    const tables=Object.entries(inventory)
    const batch=await DB.batch(tables.map(([name,cols])=>DB.prepare('SELECT '+cols+' FROM '+name)))
    const data=Object.fromEntries(tables.map(([name],i)=>[name,batch[i].results]))
    const payload=await seal(data,month,PUBLIC_KEY)
    await ARCHIVE.prepare('INSERT OR IGNORE INTO snapshots(month,payload) VALUES (?,?)').bind(month,payload).run()
    created=await find()
    if(!created) throw Error('Backup missing')
  }
  const oldest=new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth()-11,1)).toISOString().slice(0,7)
  await ARCHIVE.prepare('DELETE FROM snapshots WHERE month<?').bind(oldest).run()
  return {at:created,count:1,backlog:0}
}

async function cleanup({DB}:Bindings,now:Date){
  const iso=now.toISOString()
  const before=(days:number)=>new Date(+now-days*86400000).toISOString().slice(0,19).replace('T',' ')
  const targets=[
    ...['oauthAccessToken','oauthRefreshToken','oauthClientAssertion','verification','session'].map(t=>[t,'expiresAt',iso]),
    ['app_access_requests','requested_at',before(90)],['app_email_invites','revoked_at',before(30)],
    ['delegated_grants','expires',Math.floor(+now/1000)],['delegated_decisions','expires',Math.floor(+now/1000)],
    ['audit','at',Math.floor(+now/1000)-30*86400]
  ]
  const batch=await DB.batch(targets.map(([table,col,cutoff])=>DB.prepare(
    'DELETE FROM '+table+' WHERE rowid IN (SELECT rowid FROM '+table+' WHERE '+col+' < ? ORDER BY '+col+' LIMIT 5000)'
  ).bind(cutoff)))
  const pending=await DB.batch(targets.map(([table,col,cutoff])=>DB.prepare(
    'SELECT 1 FROM '+table+' WHERE '+col+' < ? LIMIT 1'
  ).bind(cutoff)))
  return {backlog:pending.filter(r=>r.results.length).length,at:Math.floor(+now/1000),count:batch.reduce((sum,r)=>sum+r.meta.changes,0)}
}

export async function maintain(env:Bindings,now:Date){
  let failed=false
  for(const job of [snapshot,cleanup]){
    const name=job===snapshot?'backup':'cleanup'
    try {
      const {at,count,backlog}=await job(env,now)
      await env.DB.prepare('INSERT INTO operations(job,succeeded,changes,backlog) VALUES(?,?,?,?) ON CONFLICT(job) DO UPDATE SET succeeded=excluded.succeeded,failed=NULL,changes=excluded.changes,backlog=excluded.backlog')
        .bind(name,at,count,backlog).run()
    } catch {
      failed=true
      await env.DB.prepare('INSERT INTO operations(job,failed) VALUES(?,unixepoch()) ON CONFLICT(job) DO UPDATE SET failed=unixepoch()').bind(name).run()
    }
  }
  if(failed) throw Error('Check maintenance dashboard')
}
export default {
  async scheduled(_event:ScheduledController,env:Bindings){await maintain(env,new Date())}
}
