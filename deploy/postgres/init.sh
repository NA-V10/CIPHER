#!/bin/sh
# Runs once, as the Postgres superuser, on first container start
# (/docker-entrypoint-initdb.d). Creates two databases with separate roles:
#
#   cipher_main   owner cipher_main_owner  (migrations)  runtime cipher_main_app
#   cipher_vault  owner cipher_vault_owner (migrations)  runtime cipher_vault_app
#
# Runtime roles get DML only (no DDL). Neither main role can connect to the
# vault database, and the vault roles cannot connect to the main database.
set -eu
: "${CIPHER_MAIN_OWNER_PASSWORD:?}" "${CIPHER_MAIN_APP_PASSWORD:?}"
: "${CIPHER_VAULT_OWNER_PASSWORD:?}" "${CIPHER_VAULT_APP_PASSWORD:?}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v main_owner_pw="$CIPHER_MAIN_OWNER_PASSWORD" -v main_app_pw="$CIPHER_MAIN_APP_PASSWORD" \
  -v vault_owner_pw="$CIPHER_VAULT_OWNER_PASSWORD" -v vault_app_pw="$CIPHER_VAULT_APP_PASSWORD" <<'SQL'
CREATE ROLE cipher_main_owner  LOGIN PASSWORD :'main_owner_pw';
CREATE ROLE cipher_main_app    LOGIN PASSWORD :'main_app_pw';
CREATE ROLE cipher_vault_owner LOGIN PASSWORD :'vault_owner_pw';
CREATE ROLE cipher_vault_app   LOGIN PASSWORD :'vault_app_pw';

CREATE DATABASE cipher_main  OWNER cipher_main_owner;
CREATE DATABASE cipher_vault OWNER cipher_vault_owner;

REVOKE ALL ON DATABASE cipher_main  FROM PUBLIC;
REVOKE ALL ON DATABASE cipher_vault FROM PUBLIC;
GRANT CONNECT ON DATABASE cipher_main  TO cipher_main_app;
GRANT CONNECT ON DATABASE cipher_vault TO cipher_vault_app;
SQL

for db in main vault; do
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "cipher_$db" <<SQL
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO cipher_${db}_owner;
GRANT USAGE ON SCHEMA public TO cipher_${db}_app;
ALTER DEFAULT PRIVILEGES FOR ROLE cipher_${db}_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cipher_${db}_app;
ALTER DEFAULT PRIVILEGES FOR ROLE cipher_${db}_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO cipher_${db}_app;
SQL
done
