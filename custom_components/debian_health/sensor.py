"""Health and performance sensors."""
from __future__ import annotations

from homeassistant.components.sensor import SensorEntity
from homeassistant.const import UnitOfTemperature

from .const import DOMAIN
from .entity import DebianHealthEntity


async def async_setup_entry(hass, entry, async_add_entities):
    coordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([
        DebianHealthStatus(coordinator),
        DebianHealthMetric(coordinator, "ram_available_gib", "Available RAM", "GiB", "mdi:memory"),
        DebianHealthMetric(coordinator, "load_5m", "5-minute load", None, "mdi:speedometer"),
        DebianHealthMetric(coordinator, "swap_used_gib", "Swap used", "GiB", "mdi:swap-horizontal"),
        DebianHealthMetric(coordinator, "highest_temperature_c", "Peak temperature", UnitOfTemperature.CELSIUS, "mdi:thermometer"),
        DebianHealthMetric(coordinator, "docker_running", "Running containers", None, "mdi:docker"),
    ])


class DebianHealthStatus(DebianHealthEntity, SensorEntity):
    _attr_name = "Health"
    _attr_icon = "mdi:shield-check"

    def __init__(self, coordinator):
        super().__init__(coordinator, "health")

    @property
    def native_value(self):
        return (self.coordinator.data or {}).get("status", "Incomplete")

    @property
    def icon(self):
        return {
            "Healthy": "mdi:check-circle",
            "Warning": "mdi:alert",
            "Critical": "mdi:alert-octagon",
            "Incomplete": "mdi:help-circle-outline",
        }.get(self.native_value, "mdi:help-circle")

    @property
    def extra_state_attributes(self):
        data = self.coordinator.data or {}
        return {
            key: data.get(key) for key in (
                "checked_at", "version", "check_count", "issue_count",
                "critical_count", "warning_count", "unknown_count",
                "report", "prompt", "metrics",
            ) if key in data
        }


class DebianHealthMetric(DebianHealthEntity, SensorEntity):
    def __init__(self, coordinator, metric: str, name: str, unit: str | None, icon: str):
        super().__init__(coordinator, metric)
        self._metric = metric
        self._attr_name = name
        self._attr_icon = icon
        self._attr_native_unit_of_measurement = unit
        self._attr_state_class = "measurement"

    @property
    def native_value(self):
        return (self.coordinator.data or {}).get("metrics", {}).get(self._metric)

    @property
    def available(self):
        return self.native_value is not None
