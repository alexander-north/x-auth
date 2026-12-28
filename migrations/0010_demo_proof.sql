ALTER TABLE delegated_grants ADD COLUMN demo_proof TEXT;
CREATE TRIGGER delegated_previous_writer AFTER UPDATE OF id ON delegated_grants
  WHEN NEW.id<>OLD.id AND OLD.demo_proof IS NOT NULL AND NEW.demo_proof=OLD.demo_proof
    AND NEW.code_hash IS NOT NULL AND NEW.refresh_hash IS NULL BEGIN
  UPDATE delegated_grants SET demo_proof=NULL WHERE id=NEW.id;
END;
