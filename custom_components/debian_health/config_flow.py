"""User-interface configuration and host-key confirmation."""
from __future__ import annotations

import asyncio
import logging
import os

import asyncssh
import voluptuous as vol

from homeassistant import config_entries
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME

from .const import (
    AUTH_KEY, AUTH_PASSWORD, CONF_AUTH_TYPE, CONF_DATA_MOUNT,
    CONF_EXPECT_DOCKER, CONF_EXPECT_TAILSCALE, CONF_KEY_PATH, CONF_NAME,
    CONF_SERVER_KEY, DEFAULT_DATA_MOUNT, DOMAIN,
)
from .ssh_client import test_ssh_access

_LOGGER = logging.getLogger(__name__)


def user_schema(defaults: dict | None = None) -> vol.Schema:
    values = defaults or {}
    return vol.Schema({
        vol.Required(CONF_NAME, default=values.get(CONF_NAME, "Debian host")): str,
        vol.Required(CONF_HOST, default=values.get(CONF_HOST, "")): str,
        vol.Required(CONF_PORT, default=values.get(CONF_PORT, 22)): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
        vol.Required(CONF_USERNAME, default=values.get(CONF_USERNAME, "")): str,
        vol.Required(CONF_AUTH_TYPE, default=values.get(CONF_AUTH_TYPE, AUTH_KEY)): vol.In([AUTH_KEY, AUTH_PASSWORD]),
        vol.Optional(CONF_KEY_PATH, default=values.get(CONF_KEY_PATH, "/config/.ssh/id_ed25519")): str,
        vol.Optional(CONF_PASSWORD): str,
        vol.Optional(CONF_DATA_MOUNT, default=values.get(CONF_DATA_MOUNT, DEFAULT_DATA_MOUNT)): str,
        vol.Required(CONF_EXPECT_DOCKER, default=values.get(CONF_EXPECT_DOCKER, False)): bool,
        vol.Required(CONF_EXPECT_TAILSCALE, default=values.get(CONF_EXPECT_TAILSCALE, False)): bool,
    })


class DebianHealthConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Set up SSH access with explicit server fingerprint confirmation."""

    VERSION = 1

    def __init__(self) -> None:
        self._pending: dict = {}
        self._fingerprint: str = ""
        self._key_type: str = ""

    async def async_step_user(self, user_input: dict | None = None):
        errors: dict = {}
        if user_input is not None:
            host = user_input[CONF_HOST].strip()
            user = user_input[CONF_USERNAME].strip()
            mount = user_input.get(CONF_DATA_MOUNT, "").strip()
            user_input[CONF_HOST] = host
            user_input[CONF_USERNAME] = user
            user_input[CONF_DATA_MOUNT] = mount
            if not host or not user or not user_input[CONF_NAME].strip():
                errors["base"] = "invalid_input"
            elif mount and (not os.path.isabs(mount) or len(mount) > 200 or "\n" in mount):
                errors["base"] = "invalid_mount"
            elif user_input[CONF_AUTH_TYPE] == AUTH_PASSWORD and not user_input.get(CONF_PASSWORD):
                errors["base"] = "missing_password"
            elif user_input[CONF_AUTH_TYPE] == AUTH_KEY and not user_input.get(CONF_KEY_PATH):
                errors["base"] = "missing_key_path"
            else:
                try:
                    key = await asyncio.wait_for(
                        asyncssh.get_server_host_key(host, port=user_input[CONF_PORT]),
                        timeout=12,
                    )
                    if key is None:
                        errors["base"] = "hostkey_unavailable"
                    else:
                        self._fingerprint = key.get_fingerprint("sha256")
                        self._key_type = key.export_public_key().decode("ascii").split()[0]
                        user_input[CONF_SERVER_KEY] = key.export_public_key().decode("ascii").strip()
                        self._pending = user_input
                        return await self.async_step_verify()
                except (asyncio.TimeoutError, OSError, asyncssh.Error) as exc:
                    _LOGGER.debug("SSH fingerprint discovery failed: %s", type(exc).__name__)
                    errors["base"] = "cannot_connect"
        return self.async_show_form(
            step_id="user", data_schema=user_schema(user_input), errors=errors
        )

    async def async_step_verify(self, user_input: dict | None = None):
        errors: dict = {}
        if user_input is not None:
            if not user_input.get("verified", False):
                errors["base"] = "confirm_fingerprint"
            else:
                try:
                    await test_ssh_access(self._pending)
                except (asyncssh.PermissionDenied, asyncssh.KeyImportError):
                    errors["base"] = "invalid_auth"
                except asyncssh.HostKeyNotVerifiable:
                    errors["base"] = "hostkey_changed"
                except (OSError, asyncssh.Error, ValueError, asyncio.TimeoutError) as exc:
                    _LOGGER.debug("SSH authentication test failed: %s", type(exc).__name__)
                    errors["base"] = "cannot_connect"
                else:
                    unique = f"{self._pending[CONF_USERNAME]}@{self._pending[CONF_HOST]}:{self._pending[CONF_PORT]}"
                    await self.async_set_unique_id(unique)
                    self._abort_if_unique_id_configured()
                    return self.async_create_entry(
                        title=self._pending[CONF_NAME], data=self._pending
                    )
        return self.async_show_form(
            step_id="verify",
            data_schema=vol.Schema({vol.Required("verified", default=False): bool}),
            description_placeholders={
                "host": self._pending.get(CONF_HOST, "host"),
                "fingerprint": self._fingerprint,
                "key_type": self._key_type,
            },
            errors=errors,
        )

    @staticmethod
    def async_get_options_flow(config_entry):
        return DebianHealthOptionsFlow()


class DebianHealthOptionsFlow(config_entries.OptionsFlow):
    """Basic diagnostic coverage options, editable entirely in the UI."""

    async def async_step_init(self, user_input: dict | None = None):
        if user_input is not None:
            mount = user_input.get(CONF_DATA_MOUNT, "").strip()
            if mount and (not os.path.isabs(mount) or len(mount) > 200 or "\n" in mount):
                return self.async_show_form(
                    step_id="init", data_schema=self._schema(),
                    errors={"base": "invalid_mount"}
                )
            user_input[CONF_DATA_MOUNT] = mount
            return self.async_create_entry(title="", data=user_input)
        return self.async_show_form(step_id="init", data_schema=self._schema())

    def _schema(self):
        defaults = {**self.config_entry.data, **self.config_entry.options}
        return vol.Schema({
            vol.Optional(CONF_DATA_MOUNT, default=defaults.get(CONF_DATA_MOUNT, "")): str,
            vol.Required(CONF_EXPECT_DOCKER, default=defaults.get(CONF_EXPECT_DOCKER, False)): bool,
            vol.Required(CONF_EXPECT_TAILSCALE, default=defaults.get(CONF_EXPECT_TAILSCALE, False)): bool,
        })
