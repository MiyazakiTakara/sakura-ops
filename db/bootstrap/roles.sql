-- One-time (idempotent) bootstrap run by a PostgreSQL superuser against the
-- target database, before the first migration. Creates the login roles and
-- the "sakuraops" schema. It contains no passwords.
--
--   psql -v ON_ERROR_STOP=1 -d <database> \
--        -v migrator_password=... -v app_password=... -f db/bootstrap/roles.sql
--
-- If a password variable is not set, it is read from the file named by
-- SAKURAOPS_MIGRATOR_PASSWORD_FILE / SAKURAOPS_APP_PASSWORD_FILE / SAKURAOPS_SIGNER_PASSWORD_FILE / SAKURAOPS_ISSUER_PASSWORD_FILE / SAKURAOPS_GATEWAY_PASSWORD_FILE / SAKURAOPS_WORKER_PASSWORD_FILE / SAKURAOPS_ENROLL_PASSWORD_FILE (preferred: the
-- value then never appears on a command line).
--
-- Roles:
--   sakuraops_migrator  owns the schema and all objects, runs migrations, the only
--                       role that can CREATE/ALTER and write the goose table.
--   sakuraops_app       the hub's runtime role: USAGE on the schema plus the exact
--                       grants each migration gives it; no DDL, no goose table access.
--   sakuraops_signer    the signer process's role (NEXT-015b): read-only on what the plan recheck reads
--                       (column-level where a table holds secrets) and INSERT on its own journal tables;
--                       it can write nothing else. The hub never connects with it.
--   sakuraops_issuer    the certificate issuer's role (NEXT-017a): reads the identity and the minimum of the host,
--                       INSERTs certificates and its journal; no UPDATE anywhere, so it can neither revoke nor
--                       un-revoke. The hub never connects with it.
--   sakuraops_gateway   the agent gateway's role (NEXT-017b): the column-level reads of the revocation lookup and its own
--                       connection-state table (SELECT, INSERT, UPDATE of its columns); no DELETE, no audit_events, no
--                       other table. The hub never connects with it.
--   sakuraops_worker    the run worker's role (NEXT-018a): reads what the plan recheck and the queue claim read, updates
--                       only the state, lease, fence and step columns of the run tables and inserts commands; no audit,
--                       no signer journal, no hosts/plans writes. The hub never connects with it.
--   sakuraops_enroll    the separate enrollment process's role (issue #99): column-limited writes on the enrollment tables, the
--                       public columns of agent_certificates and INSERT of enrollment audit rows; nothing else (no hosts, users,
--                       sessions, commands, signer or issuer tables). The hub never connects with it.
\set ON_ERROR_STOP on

\if :{?migrator_password}
\else
  \set migrator_password `cat "$SAKURAOPS_MIGRATOR_PASSWORD_FILE"`
\endif
\if :{?app_password}
\else
  \set app_password `cat "$SAKURAOPS_APP_PASSWORD_FILE"`
\endif
\if :{?signer_password}
\else
  \set signer_password `cat "$SAKURAOPS_SIGNER_PASSWORD_FILE"`
\endif
\if :{?issuer_password}
\else
  \set issuer_password `cat "$SAKURAOPS_ISSUER_PASSWORD_FILE"`
\endif
\if :{?gateway_password}
\else
  \set gateway_password `cat "$SAKURAOPS_GATEWAY_PASSWORD_FILE"`
\endif
\if :{?worker_password}
\else
  \set worker_password `cat "$SAKURAOPS_WORKER_PASSWORD_FILE"`
\endif
\if :{?enroll_password}
\else
  \set enroll_password `cat "$SAKURAOPS_ENROLL_PASSWORD_FILE"`
\endif

-- Refuse empty passwords (a missing file leaves the variable empty).
SELECT (length(:'migrator_password') = 0 OR length(:'app_password') = 0 OR length(:'signer_password') = 0 OR length(:'issuer_password') = 0 OR length(:'gateway_password') = 0 OR length(:'worker_password') = 0 OR length(:'enroll_password') = 0) AS pw_empty \gset
\if :pw_empty
  DO $$ BEGIN RAISE EXCEPTION 'bootstrap: migrator, app, signer, issuer, gateway, worker and enroll passwords must be non-empty'; END $$;
\endif

SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r)
FROM (VALUES ('sakuraops_migrator'), ('sakuraops_app'), ('sakuraops_signer'), ('sakuraops_issuer'), ('sakuraops_gateway'), ('sakuraops_worker'), ('sakuraops_enroll')) AS t(r)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec

-- Refuse to continue if any role is a member (direct or inherited) of a
-- privileged or predefined role, or if the roles are members of each other.
-- Memberships are never revoked silently: the operator must look at them.
DO $$
DECLARE bad text;
BEGIN
  WITH RECURSIVE m(member, roleid) AS (
    SELECT am.member, am.roleid FROM pg_auth_members am
    WHERE am.member IN (SELECT oid FROM pg_roles WHERE rolname IN ('sakuraops_migrator', 'sakuraops_app', 'sakuraops_signer', 'sakuraops_issuer', 'sakuraops_gateway', 'sakuraops_worker', 'sakuraops_enroll'))
    UNION
    SELECT m.member, am.roleid FROM m JOIN pg_auth_members am ON am.member = m.roleid
  )
  SELECT string_agg(DISTINCT format('%s is a member of %s', mr.rolname, gr.rolname), '; ') INTO bad
  FROM m
  JOIN pg_roles mr ON mr.oid = m.member
  JOIN pg_roles gr ON gr.oid = m.roleid
  WHERE gr.rolsuper OR gr.rolcreaterole OR gr.rolcreatedb OR gr.rolreplication OR gr.rolbypassrls
     OR gr.rolname LIKE 'pg\_%'
     OR gr.rolname IN ('sakuraops_migrator', 'sakuraops_app', 'sakuraops_signer', 'sakuraops_issuer', 'sakuraops_gateway', 'sakuraops_worker', 'sakuraops_enroll');
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'bootstrap: refusing to run, unexpected role membership (%): revoke it manually', bad;
  END IF;
END $$;

-- Harden roles that already existed: reset every privilege attribute on each run.
-- A superuser that is the bootstrap's own session user is left alone.
SELECT format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS LOGIN', rolname)
FROM pg_roles
WHERE rolname IN ('sakuraops_migrator', 'sakuraops_app', 'sakuraops_signer', 'sakuraops_issuer', 'sakuraops_gateway', 'sakuraops_worker', 'sakuraops_enroll')
  AND NOT (rolsuper AND rolname = session_user) \gexec

-- (Re)set passwords; psql quotes the variables as literals.
ALTER ROLE sakuraops_migrator WITH LOGIN PASSWORD :'migrator_password';
ALTER ROLE sakuraops_app WITH LOGIN PASSWORD :'app_password';
ALTER ROLE sakuraops_signer WITH LOGIN PASSWORD :'signer_password';
ALTER ROLE sakuraops_issuer WITH LOGIN PASSWORD :'issuer_password';
ALTER ROLE sakuraops_gateway WITH LOGIN PASSWORD :'gateway_password';
ALTER ROLE sakuraops_worker WITH LOGIN PASSWORD :'worker_password';
ALTER ROLE sakuraops_enroll WITH LOGIN PASSWORD :'enroll_password';

-- The enrollment process is the internet-facing one: bound what a compromised copy can use up (issue #99 review F5). 16 connections (the
-- process pools 8), no statement longer than 15 s and no transaction left idle for more than 30 s, as role defaults (the process asks for the
-- same; a connection made by anyone else with this role's password gets them too).
ALTER ROLE sakuraops_enroll CONNECTION LIMIT 16;
ALTER ROLE sakuraops_enroll SET statement_timeout = '15s';
ALTER ROLE sakuraops_enroll SET idle_in_transaction_session_timeout = '30s';

-- Large objects: nothing in SakuraOps uses them, but every role may create them by default and they are an unbounded store outside any table
-- grant. Creation is withdrawn from PUBLIC in this database (a superuser can still use them; lo_import from a server file already is
-- superuser-only).
REVOKE EXECUTE ON FUNCTION pg_catalog.lo_create(oid), pg_catalog.lo_creat(integer), pg_catalog.lo_from_bytea(oid, bytea) FROM PUBLIC;

-- Nothing for PUBLIC: only the seven roles may connect, and nobody creates in public.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO sakuraops_migrator, sakuraops_app, sakuraops_signer, sakuraops_issuer, sakuraops_gateway, sakuraops_worker, sakuraops_enroll', current_database()) \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS sakuraops AUTHORIZATION sakuraops_migrator;
REVOKE ALL ON SCHEMA sakuraops FROM PUBLIC;
GRANT USAGE ON SCHEMA sakuraops TO sakuraops_app, sakuraops_signer, sakuraops_issuer, sakuraops_gateway, sakuraops_worker, sakuraops_enroll;
