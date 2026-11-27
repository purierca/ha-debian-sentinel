"""Base entity/device metadata."""
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN


class DebianHealthEntity(CoordinatorEntity):
    """A native HA entity attached to a Debian host device."""

    _attr_has_entity_name = True

    def __init__(self, coordinator, suffix: str):
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.entry.entry_id}_{suffix}"
        self._entry = coordinator.entry

    @property
    def device_info(self) -> DeviceInfo:
        return DeviceInfo(
            identifiers={(DOMAIN, self._entry.entry_id)},
            name=self._entry.title,
            manufacturer="Debian",
            model="Linux host (SSH)",
            sw_version=str((self.coordinator.data or {}).get("version", "0.3")),
        )
