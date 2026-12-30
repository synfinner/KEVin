"""Best-effort Cloudflare cache purge for the public KEVin hostname."""

import logging
import os

from dotenv import load_dotenv
import requests

load_dotenv()

logger = logging.getLogger(__name__)

CLOUDFLARE_ZONE_ID = "3aa021b5267f8aaefe963324423203f7"
CLOUDFLARE_PURGE_URL = (
    "https://api.cloudflare.com/client/v4/zones/" f"{CLOUDFLARE_ZONE_ID}/purge_cache"
)
CLOUDFLARE_PURGE_PREFIXES = (
    "kevin.gtfkd.com/kev",
    "kevin.gtfkd.com/api/kev",
    "kevin.gtfkd.com/vuln",
    "kevin.gtfkd.com/api/vuln",
    "kevin.gtfkd.com/rss",
)
CLOUDFLARE_PURGE_TIMEOUT_SECONDS = 5


def purge_kevin_cache() -> bool:
    """Purge cached KEVin API URLs when a Cache Purge token is configured.

    Missing tokens skip the call. Network errors and unsuccessful Cloudflare
    responses are logged without the token and never raised to the caller.

    Returns:
        True when Cloudflare accepted the purge, otherwise False.
    """
    token = (os.getenv("CLOUDFLARE_API_TOKEN") or "").strip()
    if not token:
        return False

    try:
        response = requests.post(
            CLOUDFLARE_PURGE_URL,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json={"prefixes": list(CLOUDFLARE_PURGE_PREFIXES)},
            timeout=CLOUDFLARE_PURGE_TIMEOUT_SECONDS,
        )
        payload = response.json()
        if response.status_code != 200 or payload.get("success") is not True:
            logger.warning("Cloudflare cache purge failed")
            return False
        return True
    except Exception:
        logger.warning("Cloudflare cache purge failed")
        return False
