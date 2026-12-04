-- +goose Up
-- NEXT-027 review F4. The gateway decided "may this host receive a command" from the host state it read at the last recheck, so a command
-- that was `ready` could be offered in the window between a suspension (or retirement) committing and the next recheck. The offer
-- transaction now reads the host state under a row lock (FOR SHARE: a suspension waits for the offer's transaction, or the offer sees it).
-- The gateway has no UPDATE privilege on hosts, which FOR SHARE needs, and gets none: this SECURITY DEFINER function returns only the
-- state string of one host and is the only new capability. Forward-only; rollback is restore from backup.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.gateway_host_state_for_offer(p_host uuid) RETURNS text LANGUAGE sql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
    SELECT state FROM sakuraops.hosts WHERE id = p_host FOR SHARE
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION sakuraops.gateway_host_state_for_offer(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sakuraops.gateway_host_state_for_offer(uuid) TO sakuraops_gateway;
