# Commissioned service key rotation

Send `POST /api/rotate/:deviceId` with the `X-Service-Rotation-Key` header
and a JSON object containing `service` and `request_id`. Use `kms-<SoC serial>`
as the device ID and choose one service per request.

| Service value | DUT client identity |
| --- | --- |
| `ldap-dmz` | DMZ LDAPS |
| `ldap-it` | IT LDAPS |
| `syslog` | SIEM forwarding |
| `tr069-client` | TR-069 ACS |

Create a unique request ID before posting and persist it for retries. The
response has a `Location` header and `status_url`. Read that URL with the same
operator key. HTTP 202 means the MQTT broker accepted the message for
publication. `completed` requires an authenticated acknowledgement from the
device for both selection and reload. Check the individual service separately
for TLS and application traffic. An offline DUT may miss the non-retained
command. Retry the same ID after reconnection. A reused ID for another service
or device returns HTTP 409.

When the device reports `reload_pending`, retry that ID to retry the reload.
When it reports `rotation_pending`, the DUT must reconcile the recorded
operation before another forced replacement is safe. ACS resumes a verifiable
staged generation on the same ID. A pending LDAP or SIEM KMS ledger requires
inspection if the original operation's outcome is unknown.

The existing MQTT container reads the distinct 64-character hexadecimal key
from `SERVICE_ROTATION_OPERATOR_KEY_FILE`, defaulting to
`/app/commission-state/service-rotation/operator.key`. Provision this file mode
0600 under a private 0700 directory owned by the service user. Keep the same
directory mounted across deployments so correlated records survive. Commands
and responses are restricted to the matching factory IDevID MQTT session.
