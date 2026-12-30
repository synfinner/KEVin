"""HTTP cache validators and Cache-Control policy for public KEVin reads."""

import hashlib

from flask import request
from werkzeug.http import unquote_etag

PUBLIC_CACHE_CONTROL = (
    "public, max-age=300, stale-while-revalidate=60, stale-if-error=600"
)
UNCACHEABLE_CACHE_CONTROL = "no-store"


def is_public_conditional_path(path: str) -> bool:
    """Return whether a path is a public JSON or RSS cacheable resource.

    Args:
        path: Request path without the query string.

    Returns:
        True when the path is in the public conditional-GET set.
    """
    if path in {"/rss", "/kev", "/api/kev"}:
        return True
    if path.startswith("/kev/") or path.startswith("/api/kev/"):
        return True
    if path.startswith("/api/vuln/"):
        return True
    if path.startswith("/vuln/") and not path.endswith("/report"):
        return True
    return False


def strong_etag_for_body(body: bytes) -> str:
    """Return a strong quoted SHA-256 ETag for a serialized response body.

    Args:
        body: Uncompressed response bytes.

    Returns:
        A quoted strong ETag value.
    """
    return f'"{hashlib.sha256(body).hexdigest()}"'


def apply_http_cache_headers(response):
    """Attach cache validators and Cache-Control to the current response.

    Successful public GET and HEAD responses receive a strong ETag and the
    shared public Cache-Control policy. Matching If-None-Match validators
    become 304 responses with an empty body. Errors, 429s, and redirects
    are marked uncacheable.

    Args:
        response: Flask response produced by the current request.

    Returns:
        The same response, possibly converted to 304.
    """
    status = response.status_code
    if status >= 400 or 300 <= status < 400:
        response.headers["Cache-Control"] = UNCACHEABLE_CACHE_CONTROL
        response.headers.pop("ETag", None)
        return response

    if request.method not in {"GET", "HEAD"}:
        return response
    if not is_public_conditional_path(request.path):
        return response
    if not 200 <= status < 300:
        return response

    etag = strong_etag_for_body(response.get_data())
    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = PUBLIC_CACHE_CONTROL
    if _if_none_match_matches(etag):
        response.status_code = 304
        response.set_data(b"")
        response.headers["Cache-Control"] = PUBLIC_CACHE_CONTROL
    return response


def _if_none_match_matches(etag: str) -> bool:
    """Return whether If-None-Match matches the current strong validator.

    Args:
        etag: Quoted strong ETag for the uncompressed body.

    Returns:
        True when the request validator matches or is ``*``.
    """
    requested = request.if_none_match
    if not requested:
        return False
    current, _weak = unquote_etag(etag)
    if "*" in requested:
        return True
    return bool(current) and requested.contains_weak(current)
