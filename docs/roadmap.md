# Roadmap

- [ ] Validate ASN.1 parsing against real attestation samples (needs a real
      GrapheneOS device to generate test vectors)
- [ ] Share the nonce store across processes (currently in-memory)
- [ ] Automate allowlist updates from GrapheneOS release metadata
- [ ] Wire the revocation list check (`app/revocation.py`) into `/verify`
- [ ] Load the pinned Google hardware attestation roots
- [ ] Enforce the patch-level policy (`max_patch_age_days`)
- [ ] Issue signed verdict tokens
- [ ] Add policy engine (risk tiers instead of binary pass/fail)
- [ ] Support additional OSes (CalyxOS, LineageOS+microG)
- [ ] Client-side sample (Android) showing how to request a nonce and
      generate the attestation key
- [ ] Threat model doc: replay, key extraction, downgrade attacks

See [architecture.md](architecture.md#not-implemented-yet) for what `/verify`
does today.
