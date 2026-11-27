"""Download safe host-health diagnostics from Home Assistant."""
from __future__ import annotations

from .const import DOMAIN


async def async_get_config_entry_diagnostics(hass, entry) -> dict:
    """Provide scan results only, never authentication credentials or raw logs."""
    coordinator = hass.data[DOMAIN][entry.entry_id]
    result = coordinator.data or {}
    return {
        "device_name": entry.title,
        "status": result.get("status", "Incomplete"),
        "checked_at": result.get("checked_at"),
        "metrics": result.get("metrics", {}),
        "critical_count": result.get("critical_count"),
        "warning_count": result.get("warning_count"),
        "unknown_count": result.get("unknown_count"),
        "report": result.get("report", ""),
        "prompt": result.get("prompt", ""),
    }
