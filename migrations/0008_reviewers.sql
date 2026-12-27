CREATE TABLE reviewer_accounts (
  subject TEXT PRIMARY KEY NOT NULL CHECK(length(subject)=41 AND substr(subject,1,9)='reviewer_'),
  username TEXT UNIQUE COLLATE NOCASE NOT NULL,
  passwordHash TEXT NOT NULL,
  clientId TEXT NOT NULL REFERENCES oauthClient(clientId),
  websiteClientId TEXT NOT NULL REFERENCES app_access_models(client_id),
  resource TEXT NOT NULL REFERENCES oauthResource(identifier),
  redirectUri TEXT NOT NULL,
  scopes TEXT NOT NULL CHECK(json_valid(scopes)),
  generation TEXT NOT NULL,
  inheritedGrant TEXT,
  disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1))
);
CREATE INDEX reviewer_client ON reviewer_accounts(clientId,resource);
CREATE TRIGGER reviewer_provision AFTER INSERT ON reviewer_accounts BEGIN
  INSERT INTO audit(event,client,subject) VALUES('reviewer.created',NEW.clientId,(SELECT id FROM user WHERE id=NEW.subject));
END;
CREATE TRIGGER reviewer_change AFTER UPDATE ON reviewer_accounts BEGIN
  DELETE FROM delegated_grants WHERE subject=OLD.subject;
  DELETE FROM session WHERE userId=OLD.subject;
  INSERT INTO audit(event,client,subject) VALUES(CASE WHEN NEW.disabled=1 THEN 'reviewer.disabled' ELSE 'reviewer.rotated' END,NEW.clientId,(SELECT id FROM user WHERE id=OLD.subject));
END;
