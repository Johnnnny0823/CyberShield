#!/bin/sh
# Creates the least-privileged application role and the test database.
# Runs once on first container start (docker-entrypoint-initdb.d).
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
  DO \$\$
  BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'cs_app') THEN
      CREATE ROLE cs_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '${CS_APP_PASSWORD}';
    END IF;
  END
  \$\$;
  CREATE DATABASE cybershield_test OWNER "$POSTGRES_USER";
  CREATE DATABASE cybershield_e2e OWNER "$POSTGRES_USER";
  CREATE DATABASE cybershield_lab OWNER "$POSTGRES_USER";
  GRANT CONNECT ON DATABASE cybershield_lab TO cs_app;
  GRANT CONNECT ON DATABASE cybershield_e2e TO cs_app;
  GRANT CONNECT ON DATABASE "$POSTGRES_DB" TO cs_app;
  GRANT CONNECT ON DATABASE cybershield_test TO cs_app;
EOSQL

for db in "$POSTGRES_DB" cybershield_test cybershield_e2e cybershield_lab; do
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" <<-EOSQL
    GRANT USAGE ON SCHEMA public TO cs_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cs_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO cs_app;
EOSQL
done
