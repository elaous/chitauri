# Architecture

chitauri uses the hardware attestation capability built into the Android
Keystore, which works identically regardless of which OS is installed. It does
not use Play Integrity, Play Services, or any Google account.

## Components

```
Device (GrapheneOS) --attestation cert chain--> API /verify --> Play-Integrity-shaped
                                                    |           JSON verdict (token: null)
                                                    +-- allowlist of known
                                                    |   verifiedBootKey hashes
                                                    |   (config store, seeded from
                                                    |   config/allowlist.yaml)
                                                    +-- Google's hardware root
                                                        certs (pinned; list is empty
                                                        today, see Implementation status)

Not yet wired into /verify: Google's revocation list
(https://android.googleapis.com/attestation/status, fetched and cached
by app/revocation.py).
```

The allowlist and policy live in a config store (Postgres or DynamoDB); see
[configuration.md](configuration.md) and [allowlist.md](allowlist.md).

## Verify flow

1. The client requests a single-use nonce: `POST /nonce`. A nonce is valid for
   5 minutes and is held in process memory, so it does not work across
   multiple workers.
2. The client generates an attestation key with that nonce as the challenge,
   via Android Keystore, and sends the resulting cert chain: `POST /verify`.
   `cert_chain_b64` elements MUST be standard-alphabet base64 with no newlines
   or whitespace; URL-safe or line-wrapped input is rejected with 400.
3. The server:
   - Validates the chain signatures and that the root matches a pinned Google
     hardware attestation root (the pinned list is currently empty, so no
     chain can pass this check)
   - Parses the attestation extension (OID `1.3.6.1.4.1.11129.2.1.17`)
   - Confirms `deviceLocked == true` when the OS profile sets
     `require_device_locked` (both shipped profiles do)
   - Confirms the `verifiedBootKey` hash is in the allowlist for the claimed OS
   - Confirms `verifiedBootState` matches what's expected for that OS
     (`SelfSigned` for GrapheneOS re-signed with a user key, `Verified` for
     stock/Google-certified builds)
   - Confirms the attestation challenge equals the issued nonce
   - Returns a Play-Integrity-shaped JSON verdict (`pass` or `fail` with
     reasons); the `token` field is always `null` because signed verdict
     tokens are not implemented yet

The request and response shapes are in [API.md](API.md).

## Not implemented yet

- Revocation-list checking in `/verify`
- The `max_patch_age_days` patch-level policy
- Signed verdict tokens

The `min_security_level` policy compares the attestation security level
(Software < TrustedEnvironment < StrongBox); `keymasterSecurityLevel` is not
checked.

## Implementation status

Early scaffold. The pinned Google root list in
[`app/main.py`](../app/main.py) is empty, so any request whose chain reaches
validation fails the chain check, and no request can currently return `pass`.

The ASN.1 parsing in [`app/attestation.py`](../app/attestation.py) implements
the fields documented at
https://source.android.com/docs/security/keystore/attestation but has **not
yet been validated against real device output**. Google's own reference
implementation (Apache-2.0, Java/Bouncy Castle) lives at
https://github.com/google/android-key-attestation and its successor
https://github.com/android/keyattestation; treat that as the source of truth if
this Python port disagrees with it. GrapheneOS's own
[Auditor](https://github.com/GrapheneOS/Auditor) /
[AttestationServer](https://github.com/GrapheneOS/AttestationServer) are the
closest prior art, though built for device pairing, not a third-party
relying-party API.

**Do not deploy this in production until it has been tested against real
attestation certificates from real GrapheneOS devices.**
