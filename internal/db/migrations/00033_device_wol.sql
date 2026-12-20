-- +goose Up
ALTER TABLE devices ADD COLUMN wol_mac TEXT;
ALTER TABLE devices ADD COLUMN wol_ip TEXT;
ALTER TABLE devices ADD COLUMN wol_seen_at INTEGER;

-- +goose Down
ALTER TABLE devices DROP COLUMN wol_seen_at;
ALTER TABLE devices DROP COLUMN wol_ip;
ALTER TABLE devices DROP COLUMN wol_mac;
