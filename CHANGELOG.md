# Changelog

## 0.3.0 — Marketplace packaging candidate (not yet released)

- Public name **Debian Sentinel**; retains `debian_health` integration domain for upgrade compatibility.
- Pinned SSH host-key transport: fixes AsyncSSH `import_known_hosts` argument type.
- Generic defaults for use across Debian machines rather than one Beelink.
- CI: HACS/Marketplace checks, hassfest, offline collector tests.
- Adds branding, MIT license, issue template, installation and security guidance.

## 0.2.0 — Local proof of concept

- UI SSH configuration, six-hour polling, native sensors, and a health-check button.
- Bundled collector streamed through SSH; no agent installation.
- Dashboard badge and report card with copyable AI-analysis prompt.
