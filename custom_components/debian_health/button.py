"""Read-only on-demand audit button."""
from homeassistant.components.button import ButtonEntity

from .const import DOMAIN
from .entity import DebianHealthEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([DebianHealthRunButton(hass.data[DOMAIN][entry.entry_id])])


class DebianHealthRunButton(DebianHealthEntity, ButtonEntity):
    _attr_name = "Run health check"
    _attr_icon = "mdi:play-circle"

    def __init__(self, coordinator):
        super().__init__(coordinator, "run_health_check")

    async def async_press(self):
        await self.coordinator.async_request_refresh()
