-- Apply only to a fresh, dedicated demo D1. Never part of the issuer migrations.
CREATE TABLE demo_origin (origin TEXT PRIMARY KEY);
CREATE TABLE demo_visits (
  subject TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
  active INTEGER NOT NULL DEFAULT (unixepoch()),
  ended INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX demo_activity ON demo_visits(active);
CREATE TRIGGER demo_signup BEFORE INSERT ON user BEGIN
  SELECT RAISE(ABORT,'Demo full') WHERE (SELECT count(*) FROM demo_visits)>=1000;
END;
CREATE TRIGGER demo_account AFTER INSERT ON user BEGIN
  INSERT INTO demo_visits(subject) VALUES(NEW.id);
END;
CREATE TRIGGER demo_session AFTER INSERT ON session BEGIN
  UPDATE demo_visits SET active=unixepoch() WHERE subject=NEW.userId;
END;
CREATE TRIGGER demo_use AFTER INSERT ON oauthAccessToken BEGIN
  UPDATE demo_visits SET active=unixepoch() WHERE subject=NEW.userId;
END;
CREATE TRIGGER demo_key AFTER INSERT ON passkey BEGIN
  UPDATE demo_visits SET active=unixepoch() WHERE subject=NEW.userId;
END;
CREATE TRIGGER demo_key_limit BEFORE INSERT ON passkey BEGIN
  SELECT RAISE(ABORT,'Demo key limit') WHERE (SELECT count(*) FROM passkey WHERE userId=NEW.userId)>=5;
END;
