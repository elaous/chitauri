# chitauri

An OS-neutral device integrity attestation API built on Android hardware key
attestation. It is intended to verify hardware-signed attestation certificates
from a device's TEE/StrongBox and to check the boot state against an allowlist
of known-good OS signing keys, starting with GrapheneOS and extensible to any
AOSP-based OS that publishes its verified-boot key fingerprints (CalyxOS,
LineageOS, /e/OS, etc). It does **not** use Play Integrity, Play Services, or
any Google account.

## Status

**Early scaffold. It cannot yet return a `pass` verdict: the pinned Google
root list in `app/main.py` is empty, so no chain passes validation. It MUST NOT
be used to make trust decisions.**

The attestation parsing has **not yet been validated against real device
output**. It MUST NOT be deployed in production until it has been tested
against real attestation certificates from real GrapheneOS devices. Details:
[docs/architecture.md](docs/architecture.md#implementation-status).

## Why this exists

Play Integrity's device integrity checks fail on any OS that isn't a
Google-certified build, including hardened, security-audited OSes like
GrapheneOS. That locks their users out of banking and government apps even when
the device's hardware root of trust is intact and verifiable. This service
checks the hardware claim directly and the OS against its own allowlist
([background](docs/background.md)).

## Setup

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/). The service is a
plain FastAPI app that runs on any OS with Python and uv; the local Postgres
container needs Docker.

```bash
uv sync
docker compose up -d postgres          # or point DATABASE_URL at your own Postgres
uv run alembic upgrade head            # apply schema migrations
uv run python scripts/seed_config.py   # load config/allowlist.yaml (no keys yet; safe to re-run)
```

## Quick start

```bash
uv run uvicorn app.main:app --reload
```

Then `POST /nonce`, and send the attestation cert chain generated with that
nonce to `POST /verify`. Interactive API docs are at `/docs` on the running
server.

`POST /verify` takes `nonce`, `claimed_os` (e.g. `grapheneos`), and
`cert_chain_b64`, a leaf-first list of base64 DER certs; see
[docs/API.md](docs/API.md#post-verify).

Run the tests and linter:

```bash
uv sync --group dev
uv run pytest -q
uv run ruff check .
```

Postgres-backed tests are skipped when no database is reachable; start one with
`docker compose up -d postgres` to run them.

## Documentation

- [Architecture](docs/architecture.md): components, the `/verify` flow, and what is not implemented yet.
- [Configuration](docs/configuration.md): environment variables, `DATABASE_URL`, and storage backends.
- [Populating the allowlist](docs/allowlist.md): where `verifiedBootKey` hashes come from and how to load them.
- [API reference](docs/API.md): endpoints, verdict shape, admin imports, and rate limits; schema in [openapi.json](docs/openapi.json).
- [Background](docs/background.md): the problem with Play Integrity, key attestation fields, and legal context.
- [Roadmap](docs/roadmap.md): planned work.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md)
and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report security issues as
described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

[Apache License 2.0](LICENSE) (see also [NOTICE](NOTICE)), chosen over MIT/BSD
so that device OEMs and OS vendors adopting or extending this service get an
explicit patent grant.
