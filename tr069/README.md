# Isolated TR-069 test ACS

This stack runs GenieACS CWMP, MongoDB and an NGINX mTLS proxy. It is separate from the MQTT stack and does not modify its containers or images. Only port 8754 is published by default; MongoDB and CWMP are on a private Docker network. No ACS UI or northbound API is exposed.

Deployment has not yet been verified on the remote server. It requires access to create a separate Portainer stack, a free reachable port, and the remote TLS certificate and key files. The Compose file defaults to the existing host certificate paths; `TR069_SERVER_CERT`, `TR069_SERVER_KEY`, `TR069_ACS_BIND`, and `TR069_ACS_PORT` can override them. A bind-mounted certificate renewal may require restarting only the ACS proxy to load the replacement.

The proxy trusts `client-ca.crt`, a dedicated public test CA certificate. Its private key remains outside the repository, with owner-only permissions. Never copy that key into the Docker build, Compose file or server logs. Device identities and production trust are separate decisions. The server requires a client certificate signed by this CA; an unchanged DUT without the required mTLS client identity cannot yet connect.

Validate from the IQ9075 project root with `sh tests/host/T216_tr069_acs_test.sh`. The test starts isolated local containers, performs a CWMP Inform, rejects absent and untrusted client certificates, and removes its own test stack. It uses temporary test keys distinct from the deployed CA. The design and deployment plan is `docs/tr069-mtls-design-plan.md` in that project.
