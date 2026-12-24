-- +goose Up
ALTER TABLE devices ADD COLUMN wol_target TEXT;
ALTER TABLE devices ADD COLUMN wol_port BIGINT;
ALTER TABLE devices ADD COLUMN wol_manual BIGINT NOT NULL DEFAULT 0 CHECK (wol_manual IN (0, 1));

-- +goose Down
ALTER TABLE devices DROP COLUMN wol_manual;
ALTER TABLE devices DROP COLUMN wol_port;
ALTER TABLE devices DROP COLUMN wol_target;
