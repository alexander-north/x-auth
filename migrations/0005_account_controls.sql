CREATE TABLE blocked_accounts (
  subject TEXT PRIMARY KEY NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TRIGGER audit_block AFTER INSERT ON blocked_accounts BEGIN
  INSERT INTO audit(event,client,subject) VALUES('account.blocked',NULL,NEW.subject);
END;
CREATE TRIGGER audit_unblock AFTER DELETE ON blocked_accounts BEGIN
  INSERT INTO audit(event,client,subject) VALUES('account.unblocked',NULL,(SELECT id FROM user WHERE id=OLD.subject));
END;
CREATE TRIGGER deny_blocked_session BEFORE INSERT ON session
  WHEN EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=NEW.userId) BEGIN
  SELECT RAISE(ABORT,'Account blocked');
END;
CREATE TRIGGER deny_blocked_token BEFORE INSERT ON oauthAccessToken
  WHEN EXISTS(SELECT 1 FROM blocked_accounts WHERE subject=NEW.userId) BEGIN
  SELECT RAISE(ABORT,'Account blocked');
END;
