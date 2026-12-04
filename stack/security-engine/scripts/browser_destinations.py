"""Exact browser origins accepted by the local decision server."""

from security_engine.api.admin_models import BROWSER_PROVIDERS

BROWSER_ORIGINS = {f"https://{host}": host for host in BROWSER_PROVIDERS}
