"""Run the bundled collector over SSH; no file or service installed remotely."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from pathlib import Path

import asyncssh

from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import (
    CONF_DATA_MOUNT, CONF_EXPECT_DOCKER, CONF_EXPECT_TAILSCALE,
    DEFAULT_DATA_MOUNT, SCAN_INTERVAL, SSH_RUN_TIMEOUT, STATUSES,
)
from .ssh_client import connection_kwargs

_LOGGER = logging.getLogger(__name__)
COLLECTOR_PATH = Path(__file__).with_name("collector.py")


def render_collector(source: str, settings: dict) -> str:
    """Inject only Python literal values into a fixed, bundled collector."""
    mount = settings.get(CONF_DATA_MOUNT, DEFAULT_DATA_MOUNT)
    # repr(str) cannot inject executable Python code into the literal.
    result = source.replace('DATA_MOUNT = ""', f"DATA_MOUNT = {mount!r}", 1)
    result = result.replace("EXPECT_DOCKER = True", f"EXPECT_DOCKER = {bool(settings.get(CONF_EXPECT_DOCKER, False))}", 1)
    result = result.replace("EXPECT_TAILSCALE = True", f"EXPECT_TAILSCALE = {bool(settings.get(CONF_EXPECT_TAILSCALE, False))}", 1)
    return result


def incomplete_result(reason: str) -> dict:
    """Error remains visible as an Incomplete result, never green."""
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report = (
        "## Debian host health — Incomplete\n"
        f"**Checked:** {stamp}\n\n"
        f"**Unable to complete remote scan:** {reason}\n\n"
        "### Checks to perform\n"
        "- Verify the Debian host is online and reachable over SSH.\n"
        "- Check the configured SSH account and host key.\n"
        "- Verify `python3 -V` works for the remote account.\n"
        "- Check Home Assistant logs for `debian_health` (no secrets printed).\n"
    )
    return {
        "status": "Incomplete", "checked_at": stamp,
        "critical_count": 0, "warning_count": 0,
        "unknown_count": 1, "issue_count": 1, "check_count": 0,
        "report": report,
        "prompt": "Analyze why this Debian Sentinel scan failed. Suggest safe SSH/Python connectivity and authorization checks.\n\n" + report,
        "metrics": {},
    }


class DebianHealthCoordinator(DataUpdateCoordinator[dict]):
    """Single coordinator shared by all entities for one Linux machine."""

    def __init__(self, hass, entry):
        self.entry = entry
        self._source: str | None = None
        super().__init__(
            hass, _LOGGER,
            name=f"Debian Sentinel: {entry.title}",
            update_interval=SCAN_INTERVAL,
        )

    async def _async_update_data(self) -> dict:
        """Retrieve collector output as one bounded JSON document."""
        if self._source is None:
            self._source = await self.hass.async_add_executor_job(
                COLLECTOR_PATH.read_text, "utf-8"
            )
        settings = {**self.entry.data, **self.entry.options}
        collector = render_collector(self._source, settings)
        try:
            async with asyncssh.connect(**connection_kwargs(self.entry.data)) as connection:
                result = await connection.run(
                    "python3 -", input=collector, timeout=SSH_RUN_TIMEOUT
                )
            if result.exit_status != 0:
                return incomplete_result(f"Remote Python exited with status {result.exit_status}.")
            if len(result.stdout.encode("utf-8")) > 128 * 1024:
                return incomplete_result("Audit response exceeded 128 KiB safety limit.")
            payload = json.loads(result.stdout.strip())
            if not isinstance(payload, dict) or payload.get("status") not in STATUSES:
                return incomplete_result("Collector returned an invalid health status.")
            if not isinstance(payload.get("report"), str) or not isinstance(payload.get("prompt"), str):
                return incomplete_result("Collector report or prompt was missing.")
            return payload
        except asyncssh.PermissionDenied:
            return incomplete_result("SSH authentication was denied.")
        except asyncssh.HostKeyNotVerifiable:
            return incomplete_result("SSH host key verification failed: check for a changed server key.")
        except (asyncssh.Error, OSError, TimeoutError) as exc:
            _LOGGER.warning("Debian Health scan failed (%s)", type(exc).__name__)
            return incomplete_result(f"SSH connection or remote command error ({type(exc).__name__}).")
        except (json.JSONDecodeError, UnicodeError, ValueError, TypeError) as exc:
            _LOGGER.warning("Debian Health invalid collector output (%s)", type(exc).__name__)
            return incomplete_result(f"Invalid collector JSON ({type(exc).__name__}).")
