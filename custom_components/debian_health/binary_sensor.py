"""Attention indicator: incomplete, stale and failed audits are NOT healthy."""
from __future__ import annotations

from datetime import datetime, timezone

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity

from .const import DOMAIN, STALE_AFTER
from .entity import DebianHealthEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([DebianHealthProblem(hass.data[DOMAIN][entry.entry_id])])


class DebianHealthProblem(DebianHealthEntity, BinarySensorEntity):
    _attr_name = "Needs attention"
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(self, coordinator):
        super().__init__(coordinator, "needs_attention")

    @property
    def is_on(self) -> bool:
        data = self.coordinator.data or {}
        if data.get("status") != "Healthy":
            return True
        try:
            timestamp = datetime.fromisoformat(data["checked_at"])
            if timestamp.tzinfo is None:
                return True
            return datetime.now(timezone.utc) - timestamp > STALE_AFTER
        except (ValueError, TypeError, KeyError):
            return True

    @property
    def available(self):
        # Always expose red for unknown/failed scans, not unavailable/green.
        return True
