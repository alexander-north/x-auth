CREATE TABLE app_access_models (
    client_id TEXT PRIMARY KEY NOT NULL,
    model TEXT NOT NULL CHECK (model IN ('public', 'private', 'invite', 'request'))
);

CREATE TABLE app_subject_grants (
    client_id TEXT NOT NULL REFERENCES app_access_models(client_id) ON DELETE CASCADE,
    subject TEXT NOT NULL CHECK (length(subject) > 0),
    PRIMARY KEY (client_id, subject)
);

CREATE TABLE app_email_invites (
    client_id TEXT NOT NULL REFERENCES app_access_models(client_id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    subject TEXT CHECK (length(subject) > 0),
    revoked_at TEXT,
    PRIMARY KEY (client_id, email)
);

CREATE INDEX app_email_invites_by_subject ON app_email_invites (client_id, subject)
    WHERE subject IS NOT NULL AND revoked_at IS NULL;

CREATE TABLE app_access_requests (
    client_id TEXT NOT NULL REFERENCES app_access_models(client_id) ON DELETE CASCADE,
    subject TEXT NOT NULL CHECK (length(subject) > 0),
    email TEXT NOT NULL,
    email_verified INTEGER NOT NULL CHECK (email_verified IN (0, 1)),
    requested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (client_id, subject)
);
