import {isDemoSubject} from './demo-policy.ts'

export type AccessModel = 'public' | 'private' | 'invite' | 'request';

type AdmissionUser = { id: string; email: string; emailVerified: boolean };

type PendingRequestRow = {
  subject: string;
  email: string;
  email_verified: 0 | 1;
  requested_at: string;
};

// Issued access tokens are rows that keep working at userinfo and introspection until
// they expire. Every change that can withdraw access also deletes the affected rows.
const tokenTables = ['oauthAccessToken', 'oauthRefreshToken'];

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function setAccessModel(db: D1Database, clientId: string, model: AccessModel): Promise<void> {
  await db.batch([
    ...tokenTables.map((table) => db.prepare(`
      DELETE FROM ${table} WHERE clientId = ?1
        AND EXISTS (SELECT 1 FROM app_access_models WHERE client_id = ?1 AND model <> ?2)
    `).bind(clientId, model)),
    db.prepare(`
      INSERT INTO app_access_models (client_id, model) VALUES (?1, ?2)
      ON CONFLICT (client_id) DO UPDATE SET model = excluded.model
    `).bind(clientId, model),
  ]);
}

export async function grantAccess(db: D1Database, clientId: string, subject: string): Promise<void> {
  await db.batch([
    db.prepare(`
      INSERT INTO app_subject_grants (client_id, subject) VALUES (?1, ?2)
      ON CONFLICT (client_id, subject) DO NOTHING
    `).bind(clientId, subject),
    db.prepare(`
      DELETE FROM app_access_requests WHERE client_id = ?1 AND subject = ?2
    `).bind(clientId, subject),
  ]);
}

export async function revokeAccess(db: D1Database, clientId: string, subject: string, includeOpenInvite=false): Promise<void> {
  await db.batch([
    db.prepare(`
      DELETE FROM app_subject_grants WHERE client_id = ?1 AND subject = ?2
    `).bind(clientId, subject),
    db.prepare(`
      UPDATE app_email_invites SET revoked_at = CURRENT_TIMESTAMP
      WHERE client_id = ?1 AND revoked_at IS NULL AND (subject = ?2
        ${includeOpenInvite?"OR (subject IS NULL AND email=(SELECT lower(email) FROM user WHERE id=?2 AND emailVerified=1))":""})
    `).bind(clientId, subject),
    ...tokenTables.map((table) => db.prepare(`
      DELETE FROM ${table} WHERE clientId = ?1 AND userId = ?2
    `).bind(clientId, subject)),
  ]);
}

export async function inviteAccess(db: D1Database, clientId: string, email: string): Promise<void> {
  const normalizedEmail = normalizeEmail(email);
  if (!/^[^\s@]+@[^\s@]+$/.test(normalizedEmail)) throw new Error('Invalid invitation email');

  await db.prepare(`
    INSERT INTO app_email_invites (client_id, email) VALUES (?1, ?2)
    ON CONFLICT (client_id, email) DO UPDATE SET revoked_at = NULL
  `).bind(clientId, normalizedEmail).run();
}

export async function revokeInvite(db: D1Database, clientId: string, email: string): Promise<void> {
  const address = normalizeEmail(email);
  await db.batch([
    ...tokenTables.map((table) => db.prepare(`
      DELETE FROM ${table} WHERE clientId = ?1
        AND userId IN (SELECT subject FROM app_email_invites WHERE client_id = ?1 AND email = ?2)
        AND userId NOT IN (SELECT subject FROM app_subject_grants WHERE client_id = ?1)
    `).bind(clientId, address)),
    db.prepare(`
      UPDATE app_email_invites SET revoked_at = CURRENT_TIMESTAMP
      WHERE client_id = ?1 AND email = ?2 AND revoked_at IS NULL
    `).bind(clientId, address),
  ]);
}

export async function listPendingRequests(db: D1Database, clientId: string) {
  const { results } = await db.prepare(`
    SELECT subject, email, email_verified, requested_at
    FROM app_access_requests WHERE client_id = ?1
    ORDER BY requested_at, subject
  `).bind(clientId).all<PendingRequestRow>();

  return results.map(({ subject, email, email_verified, requested_at }) => ({
    subject,
    email,
    emailVerified: email_verified === 1,
    requestedAt: requested_at,
  }));
}

export async function admit(db: D1Database, clientId: string, user: AdmissionUser): Promise<boolean> {
  if (!user.id || isDemoSubject(user.id)) return false;

  const access = await db.prepare(`
    SELECT model,
      EXISTS (
        SELECT 1 FROM app_subject_grants WHERE client_id = ?1 AND subject = ?2
      ) AS granted,
      EXISTS (
        SELECT 1 FROM app_email_invites
        WHERE client_id = ?1 AND subject = ?2 AND revoked_at IS NULL
      ) AS invited
    FROM app_access_models WHERE client_id = ?1
  `).bind(clientId, user.id).first<{ model: AccessModel; granted: 0 | 1; invited: 0 | 1 }>();

  switch (access?.model) {
    case 'public':
      return true;
    case 'private':
      return access.granted === 1;
    case 'invite': {
      if (access.granted === 1 || access.invited === 1) return true;
      if (user.emailVerified !== true) return false;

      // The guarded write lets only one subject claim an email invitation.
      const claimed = await db.prepare(`
        UPDATE app_email_invites SET subject = ?2
        WHERE client_id = ?1 AND email = ?3 AND revoked_at IS NULL
          AND (subject IS NULL OR subject = ?2)
          AND EXISTS (SELECT 1 FROM app_access_models WHERE client_id = ?1 AND model = 'invite')
        RETURNING subject
      `).bind(clientId, user.id, normalizeEmail(user.email)).first<string>('subject');
      return claimed === user.id;
    }
    case 'request': {
      if (access.granted === 1) return true;

      await db.prepare(`
        INSERT INTO app_access_requests (client_id, subject, email, email_verified)
        SELECT ?1, ?2, ?3, ?4
        WHERE EXISTS (SELECT 1 FROM app_access_models WHERE client_id = ?1 AND model = 'request')
          AND NOT EXISTS (SELECT 1 FROM app_subject_grants WHERE client_id = ?1 AND subject = ?2)
        ON CONFLICT (client_id, subject) DO NOTHING
      `).bind(clientId, user.id, user.email, user.emailVerified ? 1 : 0).run();
      return false;
    }
    default:
      return false;
  }
}
