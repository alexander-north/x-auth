import {isWebsiteSubject} from '../../packages/client/src/index.ts'

// Only this deployment has demo_visits and demo_origin. No archive binding.
export interface DemoDatabase { DB:D1Database; ORIGIN:string; ADMIN_USER_ID?:string }

export async function active(env:DemoDatabase,subject:string,issued:number) {
  if(!isWebsiteSubject(subject)) return false
  return !!await env.DB.prepare(
    `SELECT 1 FROM demo_visits v WHERE v.subject=? AND v.ended<?
      AND EXISTS (SELECT 1 FROM demo_origin WHERE origin=?)
      AND NOT EXISTS (SELECT 1 FROM blocked_accounts WHERE subject=v.subject)`
  ).bind(subject,issued,env.ORIGIN).first()
}

export async function cleanupDemo(env:DemoDatabase,now=new Date()){
  const {DB:db,ADMIN_USER_ID:operator}=env
  if(!operator||!await db.prepare(`SELECT 1 FROM demo_origin WHERE origin=?
    AND EXISTS(SELECT 1 FROM user WHERE id=? AND emailVerified=1)`).bind(env.ORIGIN,operator).first())
    throw Error('Demo operator or origin missing')
  const cutoff=Math.floor(+now/1000)-7*86400
  const stale=`SELECT subject FROM demo_visits WHERE active<? AND subject<>?
    AND NOT EXISTS (SELECT 1 FROM oauthClient WHERE userId=subject) ORDER BY active LIMIT 100`
  const jobs=[
    ...['oauthAccessToken','oauthRefreshToken','oauthClientAssertion','verification','session'].map(
      name=>[name,'expiresAt',now.toISOString()] as const),
    ['audit','at',cutoff] as const
  ]
  try{
    const results=await db.batch([
      db.prepare('DELETE FROM user WHERE id IN ('+stale+')').bind(cutoff,operator),
      ...jobs.map(([table,column,limit])=>db.prepare(
        `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${column}<? ORDER BY ${column} LIMIT 1000)`
      ).bind(limit))
    ])
    const backlog=results.some((r,i)=>r.meta.changes>=(i===0?100:1000))
    await db.prepare(`INSERT INTO operations(job,succeeded,changes,backlog) VALUES('cleanup',unixepoch(),?,?)
      ON CONFLICT(job) DO UPDATE SET succeeded=excluded.succeeded,failed=NULL,changes=excluded.changes,backlog=excluded.backlog`)
      .bind(results.reduce((n,r)=>n+r.meta.changes,0),Number(backlog)).run()
  }catch{
    await db.prepare(`INSERT INTO operations(job,failed) VALUES('cleanup',unixepoch())
      ON CONFLICT(job) DO UPDATE SET failed=excluded.failed`).run()
    throw Error('Demo cleanup failed')
  }
}

export async function resetDemo(db:D1Database,sub:string){
  await db.batch([
    db.prepare('UPDATE demo_visits SET ended=unixepoch() WHERE subject=?').bind(sub),
    ...['oauthConsent','oauthAccessToken','oauthRefreshToken','session'].map(
      t=>db.prepare('DELETE FROM '+t+' WHERE userId=?').bind(sub))
  ])
}
