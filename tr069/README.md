# Isolated TR-069 test ACS

This stack runs GenieACS CWMP, MongoDB and an NGINX TLS proxy. It is separate from the MQTT stack and does not modify its containers or images. Port 8754 requires mTLS; port 8755 permits server-only TLS for pre-commissioning tests. MongoDB and CWMP are on a private Docker network. No ACS UI or northbound API is exposed.

The separate `tr069-acs` stack is deployed at `https://acs.csyang.org:8754/` through Portainer environment 3. On 2026-12-08, normal DNS resolved to `15.235.246.236`, a trusted test client completed an Inform, absent and untrusted client certificates were rejected, and the DUT reached the endpoint. These checks do not establish an mTLS connection from the TR-069 agent. The Compose file defaults to the existing host certificate paths; `TR069_SERVER_CERT`, `TR069_SERVER_KEY`, `TR069_ACS_BIND`, and `TR069_ACS_PORT` can override them. A bind-mounted certificate renewal may require restarting only the ACS proxy to load the replacement.

The mTLS proxy verifies the client TLS handshake against `client-ca.crt` and
asks the MQTT API to authorize the certificate's common-root chain and exact
device/TR-069 URI SAN. The API rejects MQTT-service certificates signed by the
same root. A lab-CA leaf without that policy is rejected even if its TLS chain
is trusted. The proxy fails closed when the policy API is unavailable.

This test ACS does not check a CRL, distinguish bootstrap from operational
certificates, or bind a certificate identity to the CWMP device ID. Port 8755
does not authenticate clients. This is test trust, not a production authorization
boundary. The DUT TR-069 agent does not yet have outbound mTLS wiring.

Set `TR069_SERVER_TLS_BIND` and `TR069_SERVER_TLS_PORT` to override the server-only listener's bind and published port. Validate from the IQ9075 project root with `sh tests/host/T216_tr069_acs_test.sh` and `sh tests/host/T219_tr069_acs_ca_bundle_test.sh`. The first test exercises both listeners with temporary keys; the second checks the actual bundle's CA fingerprints. The current plan is `docs/tr069-kms-provisioning-plan.md` in that project.
