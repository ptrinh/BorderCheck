-- Tailscale device posture (src/tailscale.ts): the machine's node ID on its
-- tailnet, from its reports, and what was last set on that node and when.
ALTER TABLE machines ADD COLUMN tailscale_node TEXT;
ALTER TABLE machines ADD COLUMN tailscale_score INTEGER;
ALTER TABLE machines ADD COLUMN tailscale_pushed_at TEXT;
