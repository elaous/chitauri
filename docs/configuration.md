# Configuration

Settings are read from environment variables or a `.env` file (see
[`app/settings.py`](../app/settings.py)).

| Variable | Default | Purpose |
| --- | --- | --- |
| `STORAGE_BACKEND` | `postgres` | `postgres` or `dynamodb` |
| `DATABASE_URL` | local docker-compose Postgres | Postgres connection string |
| `ADMIN_API_KEY` | unset | Enables `/admin/*` endpoints when set (sent as the `X-Admin-Api-Key` header). It MUST be a random value of at least 32 characters; startup fails otherwise. |
| `ADMIN_IMPORT_MAX_ROWS`, `ADMIN_IMPORT_MAX_FILE_BYTES` | `10000`, `10000000` | Limits for admin bulk and CSV imports |
| `RATE_LIMIT_NONCE`, `RATE_LIMIT_VERIFY`, `RATE_LIMIT_ADMIN` | `20/minute`, `20/minute`, `30/minute` | Per-client-IP rate limits ([details](API.md#rate-limiting)) |
| `DYNAMODB_TABLE_PREFIX`, `DYNAMODB_REGION`, `DYNAMODB_ENDPOINT_URL` | `graphene_attest_`, unset, unset | DynamoDB backend only |

## Database

Config (the OS allowlist and policy) lives in Postgres (default) or DynamoDB
instead of a flat file; [`config/allowlist.yaml`](../config/allowlist.yaml) is
only the seed data. See [Storage backends](API.md#storage-backends) for the
adapters and the DynamoDB setup.

By default the app connects to
`postgresql+asyncpg://graphene_attest:graphene_attest@localhost:5432/graphene_attest`,
matching [`docker-compose.yml`](../docker-compose.yml). Override it with a
`DATABASE_URL` env var or a `.env` file, e.g.
`DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/db`.

The default database credentials in `docker-compose.yml` are for local
development only and MUST NOT be used in a deployment.
