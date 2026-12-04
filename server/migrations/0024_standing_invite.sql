-- 0.55 hotfix: one standing invite link per server, a long-lived community link. It never
-- expires and has no use limit, but it is a 'code' invite: every person it brings in waits for
-- approval (join request), and the pending-signup cap (SKWOD_INVITE_PENDING_SIGNUPS) still bounds
-- how many accounts it can create that nobody let in. Made on first ask, reset (old code revoked,
-- new one made) or turned off by members with Manage Invites / Administrator and the owner.
ALTER TABLE invites ADD COLUMN standing INTEGER NOT NULL DEFAULT 0 CHECK (standing IN (0, 1));
-- At most one live standing link per server (a reset revokes the old one first).
CREATE UNIQUE INDEX idx_invites_standing ON invites(server_id) WHERE standing = 1 AND status = 'active';
-- Turned off: nothing is made on the next ask until someone turns it back on (reset).
ALTER TABLE servers ADD COLUMN standing_invite_off INTEGER NOT NULL DEFAULT 0 CHECK (standing_invite_off IN (0, 1));
