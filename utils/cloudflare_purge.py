"""Best-effort origin and Cloudflare cache invalidation after a data refresh."""

import logging
import os

from dotenv import load_dotenv
import requests
from redis.exceptions import RedisError


load_dotenv()

logger = logging.getLogger(__name__)

CLOUDFLARE_ZONE_ID = "3aa021b5267f8aaefe963324423203f7"
CLOUDFLARE_PURGE_URL = (
    "https://api.cloudflare.com/client/v4/zones/"
    f"{CLOUDFLARE_ZONE_ID}/purge_cache"
)
CLOUDFLARE_PURGE_PREFIXES = (
    "kevin.gtfkd.com/kev",
    "kevin.gtfkd.com/api/kev",
    "kevin.gtfkd.com/vuln",
    "kevin.gtfkd.com/api/vuln",
    "kevin.gtfkd.com/rss",
)
CLOUDFLARE_PURGE_TIMEOUT_SECONDS = 5
ORIGIN_CACHE_PREFIXES = (
    "rss_feed_",
    "cve_exist_",
    "all_kev_vulns_",
    "cve_nvd_",
    "cve_mitre_",
    "recent_published_vulnerabilities_",
    "recent_modified_vulnerabilities_",
    "kev_data_",
    "cve_data_",
    "recent_kevs_days_",
    "vulnerability_report_",
)
ORIGIN_SCAN_COUNT = 100


def _configured_purge_token() -> str:
    """Return a header-safe purge token, or an empty string when unset."""
    token = (os.getenv("CLOUDFLARE_API_TOKEN") or "").strip()
    if not token or "\r" in token or "\n" in token:
        return ""
    return token


def _origin_redis():
    """Return the process Redis client used by the API cache."""
    from utils.cache_config import redis_client

    return redis_client


def invalidate_origin_cache() -> bool:
    """Delete public API cache entries without touching rate-limit keys.

    Returns:
        True when Redis accepted the invalidation, otherwise False.
    """
    try:
        redis_client = _origin_redis()
        for prefix in ORIGIN_CACHE_PREFIXES:
            for key in redis_client.scan_iter(
                match=f"{prefix}*",
                count=ORIGIN_SCAN_COUNT,
            ):
                redis_client.delete(key)
        return True
    except (RedisError, OSError, RuntimeError, ValueError, TypeError):
        logger.warning("Origin cache invalidation failed")
        return False


def purge_kevin_cache() -> bool:
    """Purge cached KEVin API URLs when a Cache Purge token is configured.

    Missing or unsafe tokens skip the call. Network errors and unsuccessful
    Cloudflare responses are logged without the token and never raised.

    Returns:
        True when Cloudflare accepted the purge, otherwise False.
    """
    token = _configured_purge_token()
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
            allow_redirects=False,
        )
        payload = response.json()
        if (
            response.status_code != 200
            or not isinstance(payload, dict)
            or payload.get("success") is not True
        ):
            logger.warning("Cloudflare cache purge failed")
            return False
        return True
    except (requests.RequestException, ValueError, TypeError):
        logger.warning("Cloudflare cache purge failed")
        return False


def refresh_public_caches() -> None:
    """Drop origin and edge copies of public API responses after a refresh."""
    invalidate_origin_cache()
    purge_kevin_cache()
