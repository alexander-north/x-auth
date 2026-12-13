CREATE TABLE snapshots (
  month TEXT PRIMARY KEY, created INTEGER NOT NULL DEFAULT (unixepoch()), payload TEXT NOT NULL
);
