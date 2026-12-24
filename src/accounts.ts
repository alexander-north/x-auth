// Account-level state shared by sign-in, token exchange and the operator dashboard.

// A passkey proves possession of a device, not that the Google account still exists.
export const googleRecheckMs=30*86400000

export async function isBlocked(db:D1Database,subject:string){
  return !!await db.prepare('SELECT 1 FROM blocked_accounts WHERE subject=?').bind(subject).first()
}

// The account row is written on every Google sign-in, so updatedAt is the last confirmation.
export async function googleConfirmed(db:D1Database,subject:string,now=Date.now()){
  const at=await db.prepare("SELECT max(updatedAt) AS at FROM account WHERE userId=? AND providerId='google'")
    .bind(subject).first<string>('at')
  return !!at && Date.parse(at)>now-googleRecheckMs
}

// Access tokens are opaque rows. Deleting them ends userinfo and introspection immediately.
const signOut=(db:D1Database,subject:string)=>['session','oauthAccessToken','oauthRefreshToken']
  .map(table=>db.prepare('DELETE FROM '+table+' WHERE userId=?').bind(subject))

export async function endSessions(db:D1Database,subject:string){
  await db.batch([
    db.prepare("INSERT INTO audit(event,subject) SELECT 'operator.endSessions',id FROM user WHERE id=?").bind(subject),
    ...signOut(db,subject)
  ])
}

// Triggers reject any session or token racing with this batch.
export async function blockAccount(db:D1Database,subject:string){
  await db.batch([
    db.prepare('INSERT OR IGNORE INTO blocked_accounts(subject) SELECT id FROM user WHERE id=?').bind(subject),
    ...signOut(db,subject)
  ])
}

export async function unblockAccount(db:D1Database,subject:string){
  await db.prepare('DELETE FROM blocked_accounts WHERE subject=?').bind(subject).run()
}

export async function removePasskeys(db:D1Database,subject:string){
  await db.batch([db.prepare('DELETE FROM passkey WHERE userId=?').bind(subject),...signOut(db,subject)])
}

// Google assigns an address to one account at a time. A verified sign-in from a different Google
// account means the stored holder has given the address up. Keep that person's subject, but drop the
// address, their sessions and their passkey window so that only a new Google sign-in, which supplies
// their current address, can bring the account back.
export async function reconcileEmail(db:D1Database,profile:{sub:string,email:string,email_verified:boolean}){
  if(profile.email_verified!==true){
    await db.prepare("UPDATE user SET emailVerified=0 WHERE id=(SELECT userId FROM account WHERE providerId='google' AND accountId=?)")
      .bind(profile.sub).run()
    return
  }
  const email=profile.email.toLowerCase()
  const former=`SELECT id FROM user WHERE email=? AND NOT EXISTS
    (SELECT 1 FROM account WHERE userId=user.id AND providerId='google' AND accountId=?)`
  if(!await db.prepare(former).bind(email,profile.sub).first()) return
  await db.batch([
    "INSERT INTO audit(event,subject) SELECT 'email.released',id FROM ("+former+')',
    ...['session','oauthAccessToken','oauthRefreshToken'].map(table=>'DELETE FROM '+table+' WHERE userId IN ('+former+')'),
    "UPDATE account SET updatedAt='1970-01-01T00:00:00.000Z' WHERE userId IN ("+former+')',
    "UPDATE user SET email=id||'@released.invalid',emailVerified=0 WHERE id IN ("+former+')'
  ].map(sql=>db.prepare(sql).bind(email,profile.sub)))
}
