ALTER TABLE reviewer_accounts ADD COLUMN label TEXT CHECK(length(label) BETWEEN 1 AND 80);
ALTER TABLE reviewer_accounts ADD COLUMN expiresAt INTEGER CHECK(expiresAt IS NULL OR typeof(expiresAt)='integer');
INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt)
  SELECT subject,'Demo account',subject||'@review.invalid',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP
  FROM reviewer_accounts WHERE NOT EXISTS(SELECT 1 FROM user WHERE id=subject);
DROP TRIGGER reviewer_provision;
CREATE TRIGGER reviewer_provision AFTER INSERT ON reviewer_accounts BEGIN
  INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt)
    SELECT NEW.subject,'Demo account',NEW.subject||'@review.invalid',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP
    WHERE NOT EXISTS(SELECT 1 FROM user WHERE id=NEW.subject);
  SELECT RAISE(ABORT,'Invalid demo identity') WHERE
    NOT EXISTS(SELECT 1 FROM user WHERE id=NEW.subject AND email=NEW.subject||'@review.invalid' AND emailVerified=0)
    OR EXISTS(SELECT 1 FROM account WHERE userId=NEW.subject)
    OR EXISTS(SELECT 1 FROM passkey WHERE userId=NEW.subject);
  INSERT INTO audit(event,client,subject) VALUES('demo.created',NEW.clientId,NEW.subject);
END;
DROP TRIGGER reviewer_change;
CREATE TRIGGER reviewer_change AFTER UPDATE ON reviewer_accounts BEGIN
  DELETE FROM delegated_grants WHERE subject=OLD.subject;
  DELETE FROM session WHERE userId=OLD.subject;
  INSERT INTO audit(event,client,subject) VALUES(
    CASE WHEN NEW.disabled THEN 'demo.disabled' WHEN NEW.passwordHash<>OLD.passwordHash THEN 'demo.rotated'
      ELSE 'demo.disconnected' END,NEW.clientId,NEW.subject);
END;
CREATE TRIGGER demo_no_provider BEFORE INSERT ON account WHEN NEW.userId GLOB 'reviewer_*' BEGIN
  SELECT RAISE(ABORT,'Demo accounts cannot link providers');
END;
CREATE TRIGGER demo_no_passkey BEFORE INSERT ON passkey WHEN NEW.userId GLOB 'reviewer_*' BEGIN
  SELECT RAISE(ABORT,'Demo accounts cannot enroll passkeys');
END;
