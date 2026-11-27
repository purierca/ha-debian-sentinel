"""Debian Sentinel Home Assistant integration."""
from __future__ import annotations

from pathlib import Path

from homeassistant.components.frontend import add_extra_js_url
from homeassistant.components.http import StaticPathConfig
from homeassistant.core import HomeAssistant

from .const import DOMAIN, PLATFORMS
from .coordinator import DebianHealthCoordinator

FRONTEND_FLAG = f"{DOMAIN}_frontend_registered"
FRONTEND_URL = f"/{DOMAIN}/debian-health-ui.js"


async def async_setup_entry(hass: HomeAssistant, entry) -> bool:
    """Register frontend once; create coordinator and native HA entities."""
    hass.data.setdefault(DOMAIN, {})
    if not hass.data.get(FRONTEND_FLAG):
        resource = Path(__file__).parent / "frontend" / "debian-health-ui.js"
        await hass.http.async_register_static_paths(
            [StaticPathConfig(FRONTEND_URL, str(resource), cache_headers=False)]
        )
        add_extra_js_url(hass, FRONTEND_URL)
        hass.data[FRONTEND_FLAG] = True

    coordinator = DebianHealthCoordinator(hass, entry)
    await coordinator.async_config_entry_first_refresh()
    hass.data[DOMAIN][entry.entry_id] = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(async_update_options))
    return True


async def async_update_options(hass: HomeAssistant, entry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry) -> bool:
    """Unload HA entities; keep one-time frontend registration until restart."""
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded:
        hass.data[DOMAIN].pop(entry.entry_id, None)
    return unloaded
