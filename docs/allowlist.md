# Populating the allowlist

The OS allowlist (`os_profiles` and `verified_boot_keys` tables) needs real
`verifiedBootKey` SHA-256 hashes, one row per supported OS + device + release.
GrapheneOS publishes signing key fingerprints for each release; there is no
public API for this today, so maintaining it will initially be a
manual/scripted process against their release notes and repo. This is the main
ongoing maintenance burden of running this service; see
[background.md](background.md).

## Seed data

[`config/allowlist.yaml`](../config/allowlist.yaml) ships with the
`grapheneos` and `stock_android` OS profiles and no keys. Until keys are added,
every verdict for a leaf that has a rootOfTrust fails with an empty-allowlist
reason.

The file is kept as human-editable seed data. Edit it and re-run the seed
script to sync it into the configured backend:

```bash
uv run python scripts/seed_config.py
```

## Adding keys later

To add keys afterward (e.g. for a new GrapheneOS release) without touching the
YAML file, use the admin JSON/CSV import endpoints or the CLI described in
[Importing allowlist data](API.md#importing-allowlist-data).
