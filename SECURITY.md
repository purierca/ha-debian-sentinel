# Security

Debian Sentinel runs a bundled Python diagnostic program over an authenticated, host-key-pinned SSH connection. It neither installs an agent nor modifies host configuration.

- Prefer a dedicated SSH account with only the permissions needed to read diagnostic data.
- SSH passwords/private-key paths are stored in Home Assistant configuration entries; keep HA backups private.
- Avoid granting Docker socket access unless you accept that it is equivalent to host administrator access.
- The collector never uses sudo automatically. Root-only SMART and journal checks are marked unverified unless separately authorized.
- The report contains filesystem paths, Docker container names, and command suggestions. Read the AI prompt before sharing it.
- Diagnostics deliberately omit raw journal lines, container environment variables, and Tailscale peer identities.

To disclose a security issue, contact the repository owner privately before posting a public issue.
