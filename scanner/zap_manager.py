"""
zap_manager.py
Manages connection to the ZAP daemon and session configuration.
"""
import os
import time
import logging
import re
from urllib.parse import urlparse
from zapv2 import ZAPv2

logger = logging.getLogger(__name__)


ZAP_HOST = os.getenv("ZAP_HOST", "127.0.0.1")
ZAP_PORT = int(os.getenv("ZAP_PORT", "8090"))
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "zapkey-change-me")
ZAP_PROXY = f"http://{ZAP_HOST}:{ZAP_PORT}"


def get_zap() -> ZAPv2:
    """Return a connected ZAPv2 client, retrying until ZAP is ready."""
    zap = ZAPv2(
        apikey=ZAP_API_KEY,
        proxies={"http": ZAP_PROXY, "https": ZAP_PROXY},
    )
    # verify connectivity
    for attempt in range(3):
        try:
            version = zap.core.version
            logger.info(f"Connected to ZAP version {version}")
            return zap
        except Exception:
            logger.warning(f"ZAP not ready yet (attempt {attempt+1}/20), retrying…")
            time.sleep(3)
    raise RuntimeError("Could not connect to ZAP daemon after 60 s. Is it running?")


def reset_session(zap: ZAPv2) -> None:
    """Wipe ZAP history and start a clean session."""
    zap.core.new_session(name="scanner_session", overwrite=True)
    logger.info("ZAP session reset.")


def configure_auth_header(zap: ZAPv2, token: str, context_id: str) -> None:
    """
    Inject an Authorization header so ZAP sends it on every request
    inside the given context.
    """
    if token.startswith("Bearer "):
        header_value = token
    else:
        header_value = f"Bearer {token}"

    # Replacement rule: replace the placeholder header in every request
    zap.replacer.add_rule(
        description="JWT Auth Header",
        enabled=True,
        matchtype="REQ_HEADER",
        matchregex=False,
        matchstring="Authorization",
        replacement=header_value,
        initiators=None,
    )
    logger.info("Auth header replacement rule registered.")


def create_context(zap: ZAPv2, target_url: str) -> str:
    """Create a ZAP context scoped to the target URL and return its ID."""
    ctx_name = f"scan_{int(time.time())}"
    ctx_id = zap.context.new_context(contextname=ctx_name)

    parsed = urlparse(target_url)
    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError(f"Invalid target_url (missing host): {target_url!r}")

    # Include both http/https and optional port/path for this host.
    escaped_host = re.escape(host)
    include_pattern = rf"^https?://{escaped_host}(:\d+)?(/.*)?$"
    zap.context.include_in_context(ctx_name, include_pattern)
    logger.info(f"Context '{ctx_name}' (id={ctx_id}) scoped to {include_pattern}")
    return ctx_id, ctx_name


def set_scan_strength(zap: ZAPv2, strength: str = "MEDIUM") -> None:
    """
    Set active scan strength for all scanners.
    strength: LOW | MEDIUM | HIGH | INSANE
    """
    policy_name = "Default Policy"
    scanners = zap.ascan.scanners(scanpolicyname=policy_name)
    for scanner in scanners:
        zap.ascan.set_scanner_attack_strength(
            id=scanner["id"],
            attackstrength=strength,
            scanpolicyname=policy_name,
        )
    logger.info(f"Scan strength set to {strength}.")
