"""Pinned-host-key SSH transport for Debian Sentinel."""
from __future__ import annotations

import asyncssh

from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME

from .const import AUTH_PASSWORD, CONF_AUTH_TYPE, CONF_KEY_PATH, CONF_SERVER_KEY, SSH_CONNECT_TIMEOUT


def connection_kwargs(data: dict) -> dict:
    """Build SSH arguments. A pinned public host key is mandatory."""
    host = data[CONF_HOST]
    port = int(data[CONF_PORT])
    public = data[CONF_SERVER_KEY]
    if not public.startswith(("ssh-ed25519 ", "ecdsa-sha2-", "ssh-rsa ", "rsa-sha2-")):
        raise ValueError("Invalid trusted SSH host key")
    address = host if port == 22 else f"[{host}]:{port}"
    known_hosts = asyncssh.import_known_hosts(f"{address} {public}\n")
    args = {
        "host": host,
        "port": port,
        "username": data[CONF_USERNAME],
        "known_hosts": known_hosts,
        "connect_timeout": SSH_CONNECT_TIMEOUT,
        "agent_path": None,
    }
    if data.get(CONF_AUTH_TYPE) == AUTH_PASSWORD:
        args["password"] = data.get(CONF_PASSWORD, "")
        args["client_keys"] = []
    else:
        args["client_keys"] = [data[CONF_KEY_PATH]]
        args["password"] = None
    return args


async def test_ssh_access(data: dict) -> None:
    """Confirm pinned key, authentication and remote Python availability."""
    async with asyncssh.connect(**connection_kwargs(data)) as connection:
        result = await connection.run("python3 -V", timeout=8)
        if result.exit_status != 0 or not result.stdout.startswith("Python 3."):
            # Some Python versions print the version to stderr.
            if result.exit_status != 0 or not result.stderr.startswith("Python 3."):
                raise ValueError("Python 3 is not accessible on the host")
