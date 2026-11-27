"""Constants for Debian Sentinel."""
from datetime import timedelta

DOMAIN = "debian_health"
VERSION = "0.3.0"
CONF_NAME = "name"
CONF_AUTH_TYPE = "auth_type"
CONF_KEY_PATH = "key_path"
CONF_DATA_MOUNT = "data_mount"
CONF_EXPECT_DOCKER = "expect_docker"
CONF_EXPECT_TAILSCALE = "expect_tailscale"
CONF_SERVER_KEY = "server_key"
AUTH_PASSWORD = "password"
AUTH_KEY = "private_key_file"
SCAN_INTERVAL = timedelta(hours=6)
STALE_AFTER = timedelta(hours=8)
SSH_CONNECT_TIMEOUT = 10
SSH_RUN_TIMEOUT = 56
STATUSES = frozenset(("Healthy", "Warning", "Critical", "Incomplete"))
PLATFORMS = ("sensor", "binary_sensor", "button")

# Defaults are generic; individual machines can be configured in the UI.
DEFAULT_DATA_MOUNT = ""
