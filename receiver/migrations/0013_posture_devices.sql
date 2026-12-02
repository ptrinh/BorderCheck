-- Which install a Cloudflare device ID (the WARP client's) was matched to the
-- last time Cloudflare asked for its score, so /blocked can show the person
-- at that computer its own BorderCheck result. install_id '' : no install
-- matched. Written only when the match or the score changes.
CREATE TABLE posture_devices (
  device_id TEXT PRIMARY KEY,
  install_id TEXT NOT NULL DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0,
  seen_at TEXT NOT NULL
) WITHOUT ROWID;
