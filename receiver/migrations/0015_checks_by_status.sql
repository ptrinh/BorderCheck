-- What a machine currently fails or is warned about, read from the index
-- alone. The posture endpoint (Cloudflare asks every minute) and the Tailscale
-- push want, for each machine, when its oldest fail and its oldest warning
-- began: through the primary key that read every check of the machine, pass
-- or not, three times over.
CREATE INDEX checks_by_status ON checks (install_id, status, severity, since);
