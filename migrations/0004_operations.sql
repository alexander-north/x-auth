CREATE TABLE audit (
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL DEFAULT (unixepoch()),
  event TEXT NOT NULL, client TEXT, subject TEXT REFERENCES user(id) ON DELETE SET NULL,
  status INTEGER, ref TEXT
);
CREATE INDEX audit_time ON audit(at);
CREATE INDEX audit_subject ON audit(subject,at);
CREATE TABLE operations (job TEXT PRIMARY KEY, succeeded INTEGER, failed INTEGER, changes INTEGER, backlog INTEGER);
DROP INDEX passkey_credentialID_idx;
CREATE UNIQUE INDEX unique_credential ON passkey(credentialID);
CREATE INDEX requests_time ON app_access_requests(requested_at);
CREATE INDEX invites_time ON app_email_invites(revoked_at);
CREATE INDEX verification_expiry ON verification(expiresAt);
CREATE INDEX session_expiry ON session(expiresAt);
CREATE INDEX oauthAccessToken_expiry ON oauthAccessToken(expiresAt);
CREATE INDEX oauthRefreshToken_expiry ON oauthRefreshToken(expiresAt);
CREATE INDEX oauthClientAssertion_expiry ON oauthClientAssertion(expiresAt);
INSERT INTO audit(at,event,client,subject) SELECT unixepoch(createdAt),'token.issued',clientId,userId
  FROM oauthAccessToken WHERE unixepoch(createdAt)>=unixepoch('now','-30 days');
CREATE TRIGGER erase_access BEFORE DELETE ON user BEGIN
  SELECT RAISE(ABORT,'Transfer applications first') WHERE EXISTS (SELECT 1 FROM oauthClient WHERE userId=OLD.id);
  DELETE FROM app_subject_grants WHERE subject=OLD.id;
  DELETE FROM app_access_requests WHERE subject=OLD.id;
  DELETE FROM app_email_invites WHERE subject=OLD.id OR (subject IS NULL AND OLD.emailVerified=1 AND email=lower(OLD.email));
  INSERT INTO audit(event) VALUES('account.deleted');
END;
CREATE TRIGGER audit_signin AFTER INSERT ON session BEGIN
  INSERT INTO audit(event,client,subject) VALUES('session.created',NULL,NEW.userId);
END;
CREATE TRIGGER audit_issue AFTER INSERT ON oauthAccessToken BEGIN
  INSERT INTO audit(event,client,subject) VALUES('token.issued',NEW.clientId,NEW.userId);
END;
CREATE TRIGGER audit_consent AFTER INSERT ON oauthConsent BEGIN
  INSERT INTO audit(event,client,subject) VALUES('consent.saved',NEW.clientId,NEW.userId);
END;
CREATE TRIGGER audit_consent_change AFTER UPDATE ON oauthConsent BEGIN
  INSERT INTO audit(event,client,subject) VALUES('consent.updated',NEW.clientId,NEW.userId);
END;
CREATE TRIGGER audit_enroll AFTER INSERT ON passkey BEGIN
  INSERT INTO audit(event,client,subject) VALUES('passkey.added',NULL,NEW.userId);
END;
CREATE TRIGGER audit_unenroll AFTER DELETE ON passkey BEGIN
  INSERT INTO audit(event,client,subject) VALUES('passkey.removed',NULL,(SELECT id FROM user WHERE id=OLD.userId));
END;
CREATE TRIGGER audit_register AFTER INSERT ON app_access_models BEGIN
  INSERT INTO audit(event,client,subject) VALUES('app.registered.'||NEW.model,NEW.client_id,NULL);
END;
CREATE TRIGGER audit_mode AFTER UPDATE ON app_access_models WHEN NEW.model<>OLD.model BEGIN
  INSERT INTO audit(event,client,subject) VALUES('app.mode.'||NEW.model,NEW.client_id,NULL);
END;
CREATE TRIGGER audit_grant AFTER INSERT ON app_subject_grants BEGIN
  INSERT INTO audit(event,client,subject) VALUES('access.granted',NEW.client_id,(SELECT id FROM user WHERE id=NEW.subject));
END;
CREATE TRIGGER audit_revoke AFTER DELETE ON app_subject_grants BEGIN
  INSERT INTO audit(event,client,subject) VALUES('access.revoked',OLD.client_id,(SELECT id FROM user WHERE id=OLD.subject));
END;
CREATE TRIGGER audit_request AFTER INSERT ON app_access_requests BEGIN
  INSERT INTO audit(event,client,subject) VALUES('access.requested',NEW.client_id,(SELECT id FROM user WHERE id=NEW.subject));
END;
CREATE TRIGGER audit_invite AFTER INSERT ON app_email_invites BEGIN
  INSERT INTO audit(event,client,subject) VALUES('invite.created',NEW.client_id,NULL);
END;
CREATE TRIGGER audit_claim AFTER UPDATE ON app_email_invites WHEN OLD.subject IS NULL AND NEW.subject IS NOT NULL BEGIN
  INSERT INTO audit(event,client,subject) VALUES('invite.claimed',NEW.client_id,(SELECT id FROM user WHERE id=NEW.subject));
END;
CREATE TRIGGER audit_uninvite AFTER UPDATE ON app_email_invites WHEN NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL BEGIN
  INSERT INTO audit(event,client,subject) VALUES('invite.revoked',NEW.client_id,NULL);
END;
CREATE TRIGGER audit_reinvite AFTER UPDATE ON app_email_invites WHEN NEW.revoked_at IS NULL AND OLD.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit(event,client,subject) VALUES('invite.reopened',NEW.client_id,NULL);
END;
CREATE TRIGGER valid_app_subject_grants_INSERT BEFORE INSERT ON app_subject_grants
  WHEN NEW.subject IS NOT NULL AND NOT EXISTS(SELECT 1 FROM user WHERE id=NEW.subject) BEGIN
  SELECT RAISE(ABORT,'Unknown account');
END;
CREATE TRIGGER valid_app_access_requests_INSERT BEFORE INSERT ON app_access_requests
  WHEN NEW.subject IS NOT NULL AND NOT EXISTS(SELECT 1 FROM user WHERE id=NEW.subject) BEGIN
  SELECT RAISE(ABORT,'Unknown account');
END;
CREATE TRIGGER valid_app_email_invites_UPDATE BEFORE UPDATE ON app_email_invites
  WHEN NEW.subject IS NOT NULL AND NOT EXISTS(SELECT 1 FROM user WHERE id=NEW.subject) BEGIN
  SELECT RAISE(ABORT,'Unknown account');
END;
CREATE TRIGGER valid_app_email_invites_INSERT BEFORE INSERT ON app_email_invites
  WHEN NEW.subject IS NOT NULL AND NOT EXISTS(SELECT 1 FROM user WHERE id=NEW.subject) BEGIN
  SELECT RAISE(ABORT,'Unknown account');
END;
