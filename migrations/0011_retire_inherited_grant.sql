CREATE TABLE demo_proof_migration_guard (pending INTEGER NOT NULL CHECK(pending=0));
INSERT INTO demo_proof_migration_guard
  SELECT count(*) FROM delegated_grants
  WHERE subject GLOB 'reviewer_*' AND (demo_proof IS NULL OR length(demo_proof)<>44)
    AND expires>unixepoch() AND max_expires>unixepoch();
DROP TABLE demo_proof_migration_guard;
DROP TRIGGER delegated_previous_writer;
ALTER TABLE reviewer_accounts DROP COLUMN inheritedGrant;
