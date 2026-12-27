ALTER TABLE delegated_grants ADD COLUMN browser_session TEXT REFERENCES session(id) ON DELETE SET NULL;
UPDATE delegated_grants SET browser_session=session_id;
DROP INDEX delegated_session;
ALTER TABLE delegated_grants DROP COLUMN session_id;
ALTER TABLE delegated_grants RENAME COLUMN browser_session TO session_id;
CREATE INDEX delegated_session ON delegated_grants(session_id);
ALTER TABLE delegated_grants ADD COLUMN access_expires INTEGER;
UPDATE delegated_grants SET access_expires=expires WHERE token_hash IS NOT NULL;
ALTER TABLE delegated_grants ADD COLUMN max_expires INTEGER;
UPDATE delegated_grants SET max_expires=expires+300;
ALTER TABLE delegated_grants ADD COLUMN family TEXT;
ALTER TABLE delegated_grants ADD COLUMN refresh_hash TEXT;
ALTER TABLE delegated_grants ADD COLUMN refreshing INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX delegated_family ON delegated_grants(family);
CREATE UNIQUE INDEX delegated_refresh ON delegated_grants(refresh_hash);
DROP TRIGGER delegated_issue;
CREATE TRIGGER delegated_issue AFTER UPDATE OF token_hash ON delegated_grants WHEN NEW.token_hash IS NOT NULL BEGIN
  INSERT INTO audit(event,client,subject)
    SELECT CASE WHEN OLD.refresh_hash IS NULL THEN 'delegation.issued' ELSE 'delegation.refreshed' END,clientId,NEW.subject
    FROM oauthClientResource WHERE id=NEW.link_id;
END;
CREATE TRIGGER delegated_session_end BEFORE DELETE ON session BEGIN
  DELETE FROM delegated_grants WHERE session_id=OLD.id AND refresh_hash IS NULL;
END;
CREATE TRIGGER delegated_refresh_end AFTER DELETE ON delegated_grants WHEN OLD.family IS NOT NULL BEGIN
  DELETE FROM oauthRefreshToken WHERE authorizationCodeId=OLD.family;
END;
CREATE TRIGGER delegated_replace AFTER UPDATE OF id ON delegated_grants WHEN OLD.family IS NOT NULL AND OLD.id<>NEW.id BEGIN
  DELETE FROM oauthRefreshToken WHERE authorizationCodeId=OLD.family;
END;
CREATE TRIGGER delegated_provider_delete AFTER DELETE ON oauthRefreshToken BEGIN
  DELETE FROM delegated_grants WHERE refresh_hash=OLD.token;
END;
CREATE TRIGGER delegated_provider_revoke AFTER UPDATE OF revoked ON oauthRefreshToken
  WHEN NEW.revoked IS NOT NULL AND NEW.rotatedAt IS NULL BEGIN
  DELETE FROM delegated_grants WHERE refresh_hash=NEW.token;
END;
CREATE TRIGGER delegated_refresh_orphan AFTER INSERT ON oauthRefreshToken
  WHEN EXISTS(SELECT 1 FROM oauthClientResource WHERE clientId=NEW.clientId)
  AND NOT EXISTS(SELECT 1 FROM delegated_grants g JOIN oauthClientResource l ON l.id=g.link_id
    WHERE g.family=NEW.authorizationCodeId AND g.subject=NEW.userId AND l.clientId=NEW.clientId
      AND (g.code_hash IS NOT NULL OR g.refreshing=1)) BEGIN
  DELETE FROM oauthRefreshToken WHERE id=NEW.id;
END;
