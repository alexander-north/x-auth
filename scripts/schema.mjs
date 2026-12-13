import {DatabaseSync} from 'node:sqlite'
import {getMigrations} from 'better-auth/db/migration'
import {writeFileSync} from 'node:fs'
import {createAuth} from '../src/auth.ts'
export async function schema() {
  const db = new DatabaseSync(':memory:')
  const auth = createAuth({ORIGIN:'https://test.example',GOOGLE_CLIENT_ID:'fixture',GOOGLE_CLIENT_SECRET:'fixture',BETTER_AUTH_SECRET:crypto.randomUUID()+crypto.randomUUID()}, db)
  const migration = await getMigrations(auth.options)
  const sql = await migration.compileMigrations()
  db.exec(sql)
  db.close()
  return sql
}
if (process.argv[1]?.endsWith('schema.mjs')) {
  writeFileSync('migrations/0001_identity.sql',await schema()+'\n',{flag:'wx'})
}
