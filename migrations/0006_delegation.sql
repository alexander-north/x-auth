CREATE TABLE delegated_grants (
  id TEXT PRIMARY KEY NOT NULL,
  link_id TEXT NOT NULL REFERENCES oauthClientResource(id) ON DELETE CASCADE,
  website TEXT NOT NULL REFERENCES app_access_models(client_id) ON DELETE CASCADE,
  subject TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL REFERENCES session(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  code_hash TEXT UNIQUE,
  token_hash TEXT UNIQUE,
  expires INTEGER NOT NULL,
  UNIQUE(link_id,subject),
  CHECK ((code_hash IS NULL) <> (token_hash IS NULL))
);
CREATE INDEX delegated_session ON delegated_grants(session_id);
CREATE INDEX delegated_website ON delegated_grants(website,subject);
CREATE INDEX delegated_subject ON delegated_grants(subject);
CREATE INDEX delegated_expiry ON delegated_grants(expires);
CREATE TABLE delegated_decisions (
  proof_hash TEXT PRIMARY KEY NOT NULL,
  expires INTEGER NOT NULL
);
CREATE INDEX decision_expiry ON delegated_decisions(expires);
CREATE TRIGGER delegated_block AFTER INSERT ON blocked_accounts BEGIN
  DELETE FROM delegated_grants WHERE subject=NEW.subject;
END;
CREATE TRIGGER delegated_mode AFTER UPDATE ON app_access_models WHEN NEW.model<>OLD.model BEGIN
  DELETE FROM delegated_grants WHERE website=OLD.client_id;
END;
CREATE TRIGGER delegated_withdraw AFTER DELETE ON app_subject_grants BEGIN
  DELETE FROM delegated_grants WHERE website=OLD.client_id AND subject=OLD.subject;
END;
CREATE TRIGGER delegated_uninvite AFTER UPDATE ON app_email_invites WHEN NEW.revoked_at IS NOT NULL BEGIN
  DELETE FROM delegated_grants WHERE website=OLD.client_id AND subject=OLD.subject
    AND NOT EXISTS(SELECT 1 FROM app_subject_grants WHERE client_id=OLD.client_id AND subject=OLD.subject);
END;
CREATE TRIGGER delegated_issue AFTER UPDATE OF token_hash ON delegated_grants BEGIN
  INSERT INTO audit(event,client,subject) SELECT 'delegation.issued',clientId,NEW.subject FROM oauthClientResource WHERE id=NEW.link_id;
END;
CREATE TRIGGER delegated_end AFTER DELETE ON delegated_grants BEGIN
  DELETE FROM oauthConsent WHERE userId=OLD.subject AND clientId=(SELECT clientId FROM oauthClientResource WHERE id=OLD.link_id);
  INSERT INTO audit(event,client,subject) SELECT 'delegation.ended',clientId,(SELECT id FROM user WHERE id=OLD.subject)
    FROM oauthClientResource WHERE id=OLD.link_id;
END;
CREATE TRIGGER delegated_disable AFTER UPDATE OF disabled ON oauthClient WHEN NEW.disabled=1 BEGIN
  DELETE FROM delegated_grants WHERE website=NEW.clientId OR link_id IN
    (SELECT id FROM oauthClientResource WHERE clientId=NEW.clientId);
  INSERT INTO audit(event,client) VALUES('client.disabled',NEW.clientId);
END;
