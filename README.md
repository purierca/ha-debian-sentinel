# Debian Sentinel

**Agentless Linux host health monitoring for Home Assistant.**

[![Validate](https://github.com/purierca/ha-debian-sentinel/actions/workflows/validate.yml/badge.svg)](https://github.com/purierca/ha-debian-sentinel/actions/workflows/validate.yml)

Monitors a Debian/Linux server over a pinned SSH connection and surfaces a clear **Healthy / Warning / Critical / Incomplete** status in Home Assistant. It gathers a readable report, recommended diagnostic commands, and a **Copy prompt** button for manual troubleshooting with an AI assistant.

**Status:** pre-release pilot. Local collector tests pass, but end-to-end Home Assistant/SSH and frontend tests are still required. **Do not treat a green status as a substitute for backups.**

## Features

- Six-hour checks + native **Run health check** button (no cron, YAML configuration, or remote agent).
- CPU load/activity/iowait, RAM, swap, PSI memory/IO pressure, CPU/GPU/NVMe temperatures where exposed.
- Root and optional data mount usage, read-only filesystem checks, SMART drive health when permitted.
- Systemd failed services, clock sync, default gateway, DNS resolution, optional Docker/Tailscale health.
- Kernel journal error signatures (storage I/O, GPU, Bluetooth/kernel corruption, OOM) and reboot history.
- Summarized findings with safe read-only investigation commands, history separated from current alarms.
- A read-only HA sensor and binary problem sensor, plus integration-bundled badge/report UI.
- Important inaccessible checks are flagged; optional hardware metrics that the host cannot expose are documented as coverage limitations. A Healthy status means the checks performed passed, not that every possible component was tested.

## Architecture

Home Assistant → AsyncSSH (SHA256 host key verified & pinned) → host `python3 -` (collector streamed via stdin) → bounded JSON → HA coordinator/sensors/cards.

**Required on the host:** reachable SSH server and Python 3. No collector script is installed. Docker, smartctl, journal access, and Tailscale are optional, subject to the configured monitoring expectations.

<!-- ha-marketplace:exclude-start -->
## Install from the Home Assistant Marketplace

[![Open your Home Assistant Marketplace](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=purierca&repository=ha-debian-sentinel&category=integration)

On Home Assistant **2026.11+**, open **Settings → Marketplace → Add from link**, enter `purierca/ha-debian-sentinel`, and choose **Integration** if prompted. Install it, then open **Settings → Devices & services → Add integration → Debian Sentinel**. A GitHub connection may be requested for custom repositories.

Before the repository exists, this link cannot install anything. Until release, these steps describe the expected setup, not a tested deployment.

Manual alternative: copy `custom_components/debian_health/` into the HA `/config/custom_components/` directory and restart Home Assistant.
<!-- ha-marketplace:exclude-end -->

## Configure in the UI

1. Select **Debian Sentinel** under Add integration.
2. Enter a name, IP/hostname, SSH port and username; choose password or private-key authentication.
3. Independently verify the displayed SSH server host-key SHA256 fingerprint against the host's own `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` output (or its matching key type).
4. Confirm the fingerprint. The integration stores/pins that host public key and tests `python3 -V` over SSH.
5. Enable Docker and/or Tailscale checks *only if these services are expected*; optionally set an additional mount to monitor.

Nothing is added to `configuration.yaml` or installed on the monitored server. You can edit mount and monitoring expectations under **Configure**.

**SSH privilege guidance:** Do not grant blanket sudo to Python or the Docker group just to turn a warning green. Journal and SMART checks may remain **Incomplete** if unavailable; see [Security](SECURITY.md).

## Sensors

The integration adds a host device with a status sensor, a problem binary sensor, a Run health check button, and sensors for available RAM, load, swap, peak temperature, and running containers. Actual entity IDs depend on the chosen host name; confirm in **Developer Tools → States**.

The health sensor has `report` and `prompt` attributes. The included frontend registers `custom:debian-health-badge` and `custom:debian-health-card`; a browser refresh may be required after first install.

## Dashboard

The following are examples; replace IDs with your entities:

```yaml
# Under your view's badges:
- type: custom:debian-health-badge
  mode: run
  entity: sensor.debian_host_health
  button: button.debian_host_run_health_check
- type: custom:debian-health-badge
  mode: status
  entity: sensor.debian_host_health
  name: Server
```

For a detailed report and **Copy prompt**, add the integrated card to any dashboard section:

```yaml
- type: custom:debian-health-card
  entity: sensor.debian_host_health
  button: button.debian_host_run_health_check
```

Optional: if you already use **Browser Mod**, use [`dashboard-popup.yaml`](dashboard-popup.yaml) to show the report on tapping the status badge. The integration itself does **not** depend on Browser Mod. See [`dashboard-badges.yaml`](dashboard-badges.yaml).

Clipboard access requires HTTPS/localhost; blocked access offers a selectable manual-copy fallback.

## Coverage and privacy

| System | Coverage | When incomplete |
|---|---|---|
| CPU, memory, swap, PSI | `/proc` metrics, 1 s activity sample | Unexpected missing kernel capability |
| CPU / GPU / SSD temperatures | Exposed `hwmon` data | Not exposed by hardware or driver |
| Filesystems | Used/free space, inodes, mount detection | Unreadable or unavailable mount |
| SMART | smartctl for visible block devices | Missing `smartmontools` or permissions |
| Docker (optional) | Container status, health, OOM/restarts | Missing socket permission or Docker |
| Kernel journal | Named error patterns and historical reboot details | No persistent logs or insufficient privilege |
| Tailscale (optional) | Local backend state / health warnings | Missing or inaccessible CLI |

The diagnostic report does not transmit passwords, private keys, raw journal entries, Docker environment variables, or Tailscale peer details to Home Assistant. However the host's **filesystem paths and container names** may appear in the prompt, so review before sharing with anyone.

## Testing and support

Run offline tests with `python3 -m unittest discover -s tests -v`. GitHub Actions include Marketplace/HACS validation and hassfest. End-to-end HA validation is still pending; if you find a problem, file an [issue](https://github.com/purierca/ha-debian-sentinel/issues) with sanitized information.

This is a community-created integration, not affiliated with Home Assistant or Debian.

Licensed under [MIT](LICENSE).
