# MQTT client certificate revocation

This API revokes an operational MQTT certificate issued by the existing
common Root CA. It verifies the Vault certificate's exact device/service SAN,
persists intent, revokes the serial, verifies the signed CRL and blocks that
serial before MQTT CONNECT. A matching factory IDevID connection receives the
versioned command even after the operational connection is closed.

Factory IDevID certificate/key material must never be revoked by this API.
Bootstrap and provisioning identities are excluded. Only commissioned
operational MQTT identity material is in scope; revocation stores a certificate
tombstone and never directly deletes a TPM key or modifies IDevID files.

The existing API container and state volume are used. No new container or CA
is created. TLS authenticates the peer first; operational CRL admission runs
before aedes.handle. A TLS cryptographic handshake alone does not prove MQTT
access. Factory IDevID trust remains separate and its CRL is not changed.

## Configure and deploy

Run `tools/setup-mqtt-revocation.py` with the Vault/Portainer origins, their
private credential file paths, verified endpoint ID and an owner-only local
state directory. It installs a dedicated renewable Vault token and a separate
operator key in `/app/commission-state/mqtt-revocation/`, verifies their
durability and does not revoke certificates. Files must remain owner-only.
The compose defaults select these files and the existing pinned common root.
Follow the normal version/commit/push/Portainer webhook workflow for this stack.

The token permits read of pki certificates, revocation, signed CRL refresh and
self-renewal, without issuance or access to other PKI mounts. Vault's pki/revoke
ACL cannot constrain serials by service SAN inside the common mount; that
restriction is enforced by this API. Exposure of the token could therefore
revoke another certificate from the same mount. Keep it private.

## Operator API

Use `X-MQTT-Revocation-Key` with the separate operator key:

- `POST /api/v1/mqtt-client-revocations/kms-<SoC serial>`:
  JSON `request_id`, `certificate_serial`.
- `GET /api/v1/mqtt-client-revocations/kms-<SoC serial>/<request_id>`:
  correlated authenticated status.
- `POST /api/v1/mqtt-client-recoveries/kms-<SoC serial>`:
  a new request ID and the previously revoked certificate serial. The factory
  IDevID channel asks the KMS owner to create/validate/select a replacement.
- `GET /api/v1/mqtt-client-revocations/crl`: public issuer-verified PEM CRL.

Avoid putting credentials in shell arguments. For example:

```sh
python3 tools/mqtt-revoke.py revoke --api https://api.csyang.org \
  --key-file ~/.config/tr069-test-acs/mqtt-revocation/operator.key \
  --device kms-123 --request-id operator-revoke-001 --certificate-serial 01:ab:cd
```

Status separates `ca_revoked`, `broker_enforced`, `device_acknowledged` and,
for recovery, `new_certificate_serial`/`replacement_connected`. HTTP 202 means
accepted with device work pending; poll status. A lost Vault reply retains the
intent and blocks the target while the server reconciles the signed CRL.
Reusing an ID for different input is HTTP 409. Repeating a completed recovery
does not create another key. An offline device cannot acknowledge immediately.

The existing `POST /api/rotate/:deviceId` bridge also carries a stable
`request_id` in every QoS 1 command. It generates an ID if omitted and returns
it in `delivered_payload`. Operators should supply their own ID before the
first request and reuse it for HTTP retries, including a lost HTTP response;
retrying without an ID creates a new operation. This does not automatically
reconcile a DUT rotation interrupted after recording its pending intent.

## MQTT/DUT behavior

Server-only topics `kms/<device>/revoke/v1` and
`kms/<device>/recover-mqtt/v1` are versioned and device-bound. Client command
publication and foreign-device forwarding are rejected. Revocation includes
the public target certificate and signed CRL. Only the authenticated factory
peer can send `commission/<device>/mqtt-revocation-status` acknowledgements.

DUT KMS verifies issuer, SAN, serial, CRL signature/freshness/version and stores
an owner-only per-certificate tombstone. Activation/reconnect cannot use that
certificate. New certificates remain usable. CRL refresh reconciles a device
that missed the MQTT command. Recovery is root-only and uses the existing A/B
publisher and durable request ledger. No TPM key held by a signer is deleted,
and no server-only TLS or bootstrap downgrade is introduced.

## Validation and caveats

Run `node --test test/*.test.js`. New tests use real software certificates and
TLS/MQTT CONNECT, fault injection, replay/restart, CA/device/service rejection,
operator authorization, signed CRLs and authenticated recovery status.
The paired DUT plan/tests are in `uct-iq9075/docs/mqtt-client-certificate-revocation-plan.md`
and `uct-iq9075/tests/dut/mqtt-client-revocation/`.

Revocation is irreversible for the serial; recovery issues a new certificate.
Expired/unavailable CRL state denies operational admission while preserving
factory recovery. Deployment briefly reconnects MQTT clients. Firmware/DUT
enforcing-mode and physical power-cut validation are separate from software
fault injection; the current DUT validation is in permissive mode.
