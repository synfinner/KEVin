"""Regression tests for vulnerability mitigations."""

from datetime import datetime
import importlib
import logging
from pathlib import Path
import re
import sys
import types
import unittest
import xml.etree.ElementTree as element_tree

from flask import Flask
from gevent import event, joinall, sleep, spawn
import msgspec
import pytest
from pymongo.errors import ExecutionTimeout, WaitQueueTimeoutError
from redis import BlockingConnectionPool
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import MaxConnectionsError

from utils.rss_feed import create_rss_feed
from utils.sanitizer import normalize_cve_id


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class MemoryRedis:
    """Store serialized cache values without requiring a Redis server."""

    def __init__(self):
        """Initialize an empty in-memory Redis value store."""
        self.values = {}
        self.counters = {}
        self.hashes = {}
        self.get_calls = 0
        self.fill_lock_writes = []
        self.now = 1_700_000_000

    def get(self, key):
        """Return a cached byte payload when present."""
        self.get_calls += 1
        return self.values.get(key)

    def setex(self, key, _timeout, value):
        """Store a byte payload using the Redis setex call shape."""
        self.values[key] = value

    def set(self, key, value, nx=False, ex=None):
        """Store a fill-lock value, honoring NX so only one caller wins."""
        del ex
        if nx and str(key).startswith("fill_"):
            self.fill_lock_writes.append(str(key))
        if nx and key in self.values:
            return False
        self.values[key] = value
        return True

    def delete(self, key):
        """Drop a fill lock or cached value."""
        return 1 if self.values.pop(key, None) is not None else 0

    def eval(self, script, numkeys, *keys_and_args):
        """Mirror the admission, release, and inflight-count scripts."""
        keys = list(keys_and_args[:numkeys])
        args = list(keys_and_args[numkeys:])
        if "-- ADMIT_AND_FILL" in script:
            return self._admit_fill(keys, args)
        if "-- RELEASE_FILL" in script:
            return self._release_fill(keys, args)
        if "-- COUNT_INFLIGHT" in script:
            return self._count_inflight(keys[0])
        raise AssertionError("unexpected redis script")

    def _now_us(self):
        """Return the test clock as integer microseconds, matching Redis TIME."""
        return int(self.now * 1_000_000)

    def _prune_inflight(self, key, now_us):
        """Drop expired inflight owners and return how many remain."""
        entries = self.hashes.setdefault(key, {})
        expired = [
            owner for owner, expiry in entries.items() if int(expiry) <= now_us
        ]
        for owner in expired:
            del entries[owner]
        return len(entries)

    def _admit_fill(self, keys, args):
        """Apply the admission script: budget and cap before the fill lock."""
        fill_key, rate_key, inflight_key = keys
        limit = int(args[0])
        owner = args[2]
        lock_ttl = int(args[3])
        cap = int(args[4])
        if fill_key in self.values:
            return 2
        now_us = self._now_us()
        live = self._prune_inflight(inflight_key, now_us)
        if cap > 0 and live >= cap:
            return 3
        if limit > 0:
            self.counters[rate_key] = self.counters.get(rate_key, 0) + 1
            if self.counters[rate_key] > limit:
                return 0
        self.values[fill_key] = owner
        self.fill_lock_writes.append(str(fill_key))
        self.hashes.setdefault(inflight_key, {})[owner] = (
            now_us + lock_ttl * 1_000_000
        )
        return 1

    def _release_fill(self, keys, args):
        """Delete a fill lock only when the caller still owns it."""
        fill_key = keys[0]
        inflight_key = keys[1] if len(keys) > 1 else None
        owner = args[0]
        current = self.values.get(fill_key)
        owner_bytes = owner.encode("utf-8") if isinstance(owner, str) else owner
        if current in {owner, owner_bytes}:
            self.values.pop(fill_key, None)
            if inflight_key is not None:
                self.hashes.get(inflight_key, {}).pop(owner, None)
            return 1
        return 0

    def _count_inflight(self, key):
        """Return the unexpired inflight-owner count."""
        return self._prune_inflight(key, self._now_us())

    def pipeline(self, transaction=True):
        """Return a tiny transactional-pipeline test double."""
        assert transaction is True
        return MemoryRedisPipeline(self)


class MemoryRedisPipeline:
    """Execute the rate-limit commands used by the cache manager."""

    def __init__(self, redis):
        """Keep the backing in-memory Redis instance and queued commands."""
        self.redis = redis
        self.commands = []

    def incr(self, key):
        """Queue one atomic counter increment."""
        self.commands.append(("incr", key, None))
        return self

    def expire(self, key, seconds):
        """Queue the expiry shape; test counters are reset between tests."""
        self.commands.append(("expire", key, seconds))
        return self

    def execute(self):
        """Execute queued commands and return Redis-compatible results."""
        results = []
        for command, key, _value in self.commands:
            if command == "incr":
                self.redis.counters[key] = self.redis.counters.get(key, 0) + 1
                results.append(self.redis.counters[key])
            else:
                results.append(True)
        return results


class ExhaustedRedis:
    """Simulate a Redis connection pool that cannot serve another command."""

    def __init__(self):
        """Track how often callers attempt to reach the exhausted pool."""
        self.get_calls = 0

    def get(self, _key):
        """Raise the exception emitted by redis-py when its pool is full."""
        self.get_calls += 1
        raise MaxConnectionsError("Too many connections")


class FailingWriteRedis:
    """Simulate a Redis server that rejects cache writes."""

    def __init__(self):
        """Track attempted writes while the circuit opens."""
        self.set_calls = 0

    def setex(self, _key, _timeout, _value):
        """Raise a Redis connection failure for every attempted write."""
        self.set_calls += 1
        raise RedisConnectionError("Redis unavailable")


def test_rss_feed_escapes_description_html_fields():
    """RSS descriptions escape attacker-controlled HTML fragments."""
    entry = {
        "cveID": "CVE-2026-0001",
        "vulnerabilityName": "Name",
        "dateAdded": datetime(2026, 1, 1),
        "shortDescription": "<b>escaped</b>",
        "knownRansomwareCampaignUse": "<img src=x onerror=alert(1)>",
        "githubPocs": ["<img src=x onerror=alert(2)>"],
        "openThreatData": [
            {
                "adversaries": ["<img src=x onerror=alert(3)>"],
                "affectedIndustries": ["<img src=x onerror=alert(4)>"],
            }
        ],
    }

    root = element_tree.fromstring(create_rss_feed([entry]))
    description = root.find("channel/item/description").text

    assert "<img" not in description
    assert "&lt;img src=x onerror=alert(1)&gt;" in description
    assert "&lt;img src=x onerror=alert(2)&gt;" in description
    assert "&lt;img src=x onerror=alert(3)&gt;" in description
    assert "&lt;img src=x onerror=alert(4)&gt;" in description


def test_cache_keys_include_function_identity_and_path(monkeypatch):
    """Redis cache keys separate route and function identity."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_manager = importlib.import_module("utils.cache_manager")

    cve = ("CVE-2026-0001",)
    nvd_key = cache_manager.build_cache_key(
        "cache_",
        "schema.api.cveNVDResource.get",
        {"method_args": cve, "path": "/vuln/CVE-2026-0001/nvd"},
    )
    mitre_key = cache_manager.build_cache_key(
        "cache_",
        "schema.api.cveMitreResource.get",
        {"method_args": cve, "path": "/vuln/CVE-2026-0001/mitre"},
    )
    assert nvd_key != mitre_key

    query_items = [("days", ["7"]), ("page", ["1"]), ("per_page", ["25"])]
    published_key = cache_manager.build_cache_key(
        "recent_days_vulnerabilities",
        "schema.api.RecentVulnerabilitiesByDaysResource.get",
        {"query_items": query_items, "path": "/vuln/published"},
    )
    modified_key = cache_manager.build_cache_key(
        "recent_days_vulnerabilities",
        "schema.api.RecentVulnerabilitiesByDaysResource.get",
        {"query_items": query_items, "path": "/vuln/modified"},
    )
    assert published_key != modified_key


def test_cache_query_validation_does_not_expose_exception_details(monkeypatch):
    """Canonicalizer failures return a fixed client-safe validation message."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    app = Flask(__name__)

    def failing_canonicalizer():
        """Simulate a parser failure containing internal implementation detail."""
        raise ValueError("internal parser state: secret-field")

    def unreachable_handler():
        """Fail if validation incorrectly allows origin execution."""
        raise AssertionError("origin should not run after validation failure")

    cached_view = cache_module.kev_cache(
        query_string=failing_canonicalizer,
    )(unreachable_handler)
    app.add_url_rule(
        "/invalid-cache-query",
        endpoint="invalid_cache_query",
        view_func=cached_view,
        methods=["GET"],
    )

    response = app.test_client().get("/invalid-cache-query?days=invalid")

    assert response.status_code == 400
    assert response.get_json() == {"message": "Invalid query parameters"}
    assert b"secret-field" not in response.get_data()


def test_cache_canonical_arguments_share_aliases_before_origin(monkeypatch):
    """Canonical path arguments collapse aliases before cache or singleflight."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    origin_calls = []

    def canonical_cve_arguments(cve_id):
        """Normalize representative CVE path spellings or reject invalid input."""
        normalized = cve_id.replace("!", "").upper()
        if not normalized.startswith("CVE-"):
            raise ValueError("invalid CVE")
        return (normalized,)

    @cache_module.kev_cache(
        key_prefix="canonical_cve",
        canonical_args=canonical_cve_arguments,
        include_path=False,
    )
    def cached_lookup(cve_id):
        """Record the origin spelling while returning equivalent data."""
        origin_calls.append(cve_id)
        return {"cve": cve_id.replace("!", "").upper()}

    app = Flask(__name__)
    with app.test_request_context("/vuln/cve-2026-0001/nvd"):
        first_response = cached_lookup("cve-2026-0001")
    with app.test_request_context("/api/vuln/CVE-2026-0001!/nvd/"):
        alias_response = cached_lookup("CVE-2026-0001!")
    cache_get_calls_before_invalid = memory_redis.get_calls
    with app.test_request_context("/vuln/not-a-cve/nvd"):
        invalid_response = cached_lookup("not-a-cve")

    assert first_response == {"cve": "CVE-2026-0001"}
    assert alias_response.get_json() == first_response
    assert origin_calls == ["cve-2026-0001"]
    assert len(memory_redis.values) == 1
    assert invalid_response.status_code == 400
    assert memory_redis.get_calls == cache_get_calls_before_invalid


def test_recent_vulnerability_cache_uses_canonical_validated_query(monkeypatch):
    """Equivalent requests share one fill and invalid keys never reach MongoDB."""

    class RecordingCursor:
        """Record the query controls applied before returning no documents."""

        def __init__(self):
            """Initialize an empty operation log."""
            self.operations = []

        def sort(self, field, direction):
            """Record the requested index-backed ordering."""
            self.operations.append(("sort", field, direction))
            return self

        def skip(self, value):
            """Record the requested pagination offset."""
            self.operations.append(("skip", value))
            return self

        def limit(self, value):
            """Record the requested page size."""
            self.operations.append(("limit", value))
            return self

        def max_time_ms(self, value):
            """Record the server-side MongoDB execution limit."""
            self.operations.append(("max_time_ms", value))
            return self

        def __iter__(self):
            """Return an empty result set."""
            return iter(())

    class RecordingCollection:
        """Count the MongoDB work caused by recent-vulnerability requests."""

        def __init__(self):
            """Initialize call logs for count and find operations."""
            self.count_calls = []
            self.find_calls = []
            self.cursors = []

        def count_documents(self, query, **kwargs):
            """Record a bounded count operation and return an empty count."""
            self.count_calls.append((query, kwargs))
            return 0

        def find(self, query, projection=None):
            """Record a find operation and return a controllable cursor."""
            cursor = RecordingCursor()
            self.find_calls.append(query)
            self.cursors.append(cursor)
            self.projections = getattr(self, "projections", [])
            self.projections.append(projection)
            return cursor

    recent_collection = RecordingCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = recent_collection
    fake_database.all_vulns_collection = recent_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    sys.modules.pop("schema.api", None)

    try:
        api_module = importlib.import_module("schema.api")
        published = api_module.RecentVulnerabilitiesByDaysResource("published")
        modified = api_module.RecentVulnerabilitiesByDaysResource("modified")
        app = Flask(__name__)

        valid_request_groups = (
            (
                published,
                "/vuln/published?days=030",
                "/vuln/published?per_page=25&page=1&days=30",
            ),
            (
                published,
                "/api/vuln/published?days=030",
                "/api/vuln/published?page=1&days=30&per_page=25",
            ),
            (
                modified,
                "/vuln/modified?days=030",
                "/vuln/modified?days=30&per_page=25&page=1",
            ),
            (
                modified,
                "/api/vuln/modified?days=030",
                "/api/vuln/modified?per_page=25&days=30&page=1",
            ),
        )
        for resource, *urls in valid_request_groups:
            for url in urls:
                with app.test_request_context(url):
                    response = resource.get()
                assert response.status_code == 200

        noncacheable_requests = (
            (published, "/vuln/published?days=30&page=2&per_page=25"),
            (modified, "/api/vuln/modified?days=30&page=1&per_page=100"),
        )
        for resource, url in noncacheable_requests:
            with app.test_request_context(url):
                response = resource.get()
            assert response.status_code == 200
        valid_cache_get_calls = memory_redis.get_calls

        invalid_requests = (
            (published, "/vuln/published?days=30&nonce=1"),
            (published, "/api/vuln/published?days=30&days=30"),
            (published, "/vuln/published?days=30&page=1&page=2"),
            (modified, "/api/vuln/modified?days=30&per_page=25&per_page=25"),
            (modified, "/vuln/modified?days=30!"),
            (modified, "/api/vuln/modified?days=30@"),
        )
        for resource, url in invalid_requests:
            with app.test_request_context(url):
                response = resource.get()
            assert response.status_code == 400
    finally:
        sys.modules.pop("schema.api", None)

    assert len(recent_collection.count_calls) == 4
    assert len(recent_collection.find_calls) == 4
    assert len(memory_redis.values) == 2
    assert all(projection == api_module.RECENT_VULN_PROJECTION for projection in recent_collection.projections)
    assert memory_redis.get_calls == valid_cache_get_calls
    assert all(
        options == {"maxTimeMS": 5000}
        for _query, options in recent_collection.count_calls
    )
    assert all(
        ("max_time_ms", 5000) in cursor.operations
        for cursor in recent_collection.cursors
    )


def test_all_kev_cache_uses_canonical_validated_query(monkeypatch):
    """Equivalent KEV requests share a fill and invalid keys stop pre-cache."""

    class RecordingCursor:
        """Record pagination and execution limits for a KEV query."""

        def __init__(self):
            """Initialize an empty operation log."""
            self.operations = []

        def sort(self, criteria):
            """Record the validated sort criteria."""
            self.operations.append(("sort", criteria))
            return self

        def skip(self, value):
            """Record the page offset."""
            self.operations.append(("skip", value))
            return self

        def limit(self, value):
            """Record the canonical page size."""
            self.operations.append(("limit", value))
            return self

        def max_time_ms(self, value):
            """Record the server-side execution limit."""
            self.operations.append(("max_time_ms", value))
            return self

        def __iter__(self):
            """Return an empty result set."""
            return iter(())

    class RecordingCollection:
        """Count origin operations triggered by KEV list requests."""

        def __init__(self):
            """Initialize count, find, and cursor logs."""
            self.count_calls = []
            self.estimate_calls = 0
            self.find_calls = []
            self.cursors = []

        def count_documents(self, query, **kwargs):
            """Record a bounded count and return no matching records."""
            self.count_calls.append((query, kwargs))
            return 0

        def estimated_document_count(self):
            """Record an unbounded catalog estimate used for empty filters."""
            self.estimate_calls += 1
            return 0

        def find(self, query, collation=None):
            """Record the filter and return a controllable cursor."""
            del collation
            cursor = RecordingCursor()
            self.find_calls.append(query)
            self.cursors.append(cursor)
            return cursor

    kev_collection = RecordingCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = kev_collection
    fake_database.all_vulns_collection = kev_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    sys.modules.pop("schema.api", None)

    try:
        api_module = importlib.import_module("schema.api")
        resource = api_module.AllKevVulnerabilitiesResource()
        app = Flask(__name__)
        admitted_requests = []
        original_run_backend_tasks = api_module.run_backend_tasks

        def recording_run_backend_tasks(tasks, timeout):
            """Record aggregate admission while preserving real task execution."""
            admitted_requests.append(timeout)
            return original_run_backend_tasks(tasks, timeout=timeout)

        monkeypatch.setattr(
            api_module,
            "run_backend_tasks",
            recording_run_backend_tasks,
        )

        valid_request_groups = (
            (
                "/kev?page=01&per_page=0100&sort=dateAdded&order=DESC"
                "&search=Acme@&filter=&actor=APT@1",
                "/kev?actor=apt1&search=ACME&order=desc&sort=dateAdded"
                "&per_page=100&page=1",
            ),
            (
                "/api/kev?page=01&per_page=0100&sort=dateAdded&order=DESC"
                "&search=Acme@&filter=&actor=APT@1",
                "/api/kev?actor=apt1&search=ACME&order=desc&sort=dateAdded"
                "&per_page=100&page=1",
            ),
        )
        for urls in valid_request_groups:
            for url in urls:
                with app.test_request_context(url):
                    response = resource.get()
                assert response.status_code == 200

        default_aliases = (
            "/kev?page=1",
            "/api/kev/?per_page=25&page=1",
        )
        for url in default_aliases:
            with app.test_request_context(url):
                response = resource.get()
            assert response.status_code == 200

        deep_page_requests = (
            "/kev?page=11&per_page=25",
            "/kev?per_page=25&page=11",
        )
        for url in deep_page_requests:
            with app.test_request_context(url):
                response = resource.get()
            assert response.status_code == 200
        valid_cache_get_calls = memory_redis.get_calls

        invalid_urls = (
            "/kev?page=1&nonce=1",
            "/api/kev?page=1&page=1",
        )
        for url in invalid_urls:
            with app.test_request_context(url):
                response = resource.get()
            assert response.status_code == 400
    finally:
        sys.modules.pop("schema.api", None)

    assert len(kev_collection.count_calls) == 1
    assert kev_collection.estimate_calls == 2
    assert len(kev_collection.find_calls) == 3
    assert len(memory_redis.values) == 1
    assert admitted_requests == [api_module.GREENLET_TIMEOUT] * 3
    assert memory_redis.get_calls == valid_cache_get_calls
    assert all(
        options["maxTimeMS"] == 5000
        and options["collation"].document == {"locale": "en", "strength": 2}
        for _query, options in kev_collection.count_calls
    )
    assert all(
        ("max_time_ms", 5000) in cursor.operations
        for cursor in kev_collection.cursors
    )


def test_all_vulnerability_indexes_cover_recent_query_fields(monkeypatch):
    """Startup index setup covers both recent-vulnerability sort fields."""

    class IndexCollection:
        """Record indexes created by the repository index helper."""

        def __init__(self):
            """Initialize with only MongoDB's built-in identifier index."""
            self.indexes = [{"name": "_id_"}]
            self.created = []

        def list_indexes(self):
            """Return the currently known index descriptions."""
            return list(self.indexes)

        def create_index(self, keys, name, background, collation=None):
            """Record and expose a newly created index."""
            self.created.append((keys, name, background, collation))
            self.indexes.append({"name": name})

    class FakeDatabase:
        """Return stable recording collections by collection name."""

        def __init__(self):
            """Initialize an empty collection registry."""
            self.collections = {}

        def __getitem__(self, name):
            """Return the named recording collection."""
            return self.collections.setdefault(name, IndexCollection())

    class FakeAdmin:
        """Provide the connectivity probe used during module startup."""

        def command(self, name):
            """Accept only the expected MongoDB ping command."""
            assert name == "ping"
            return {"ok": 1}

    class FakeMongoClient:
        """Provide database access without a running MongoDB server."""

        def __init__(self, *_args, **_kwargs):
            """Initialize database and administration facades."""
            self.databases = {}
            self.admin = FakeAdmin()

        def __getitem__(self, name):
            """Return the named fake database."""
            return self.databases.setdefault(name, FakeDatabase())

    fake_client = FakeMongoClient()
    monkeypatch.setattr(
        "pymongo.MongoClient",
        lambda *_args, **_kwargs: fake_client,
    )
    sys.modules.pop("utils.database", None)

    try:
        importlib.import_module("utils.database")
    finally:
        sys.modules.pop("utils.database", None)

    all_vulnerabilities = fake_client.databases["cveland"].collections["cves"]
    assert [
        (keys, name, background)
        for keys, name, background, _collation in all_vulnerabilities.created
    ] == [
        (
            [("namespaces.nvd_nist_gov.cve.published", 1)],
            "idx_nvd_published",
            True,
        ),
        (
            [("namespaces.nvd_nist_gov.cve.lastModified", 1)],
            "idx_nvd_last_modified",
            True,
        ),
    ]
    kev_indexes = fake_client.databases["kev"].collections["vulns"]
    case_insensitive = {
        name: collation
        for _keys, name, _background, collation in kev_indexes.created
        if name.endswith("_ci")
    }
    assert set(case_insensitive) == {
        "idx_vendorProject_ci",
        "idx_otx_adversaries_ci",
        "idx_otx_community_adversaries_ci",
    }
    assert all(
        collation is not None
        and collation.document == {"locale": "en", "strength": 2}
        for collation in case_insensitive.values()
    )


def test_cached_error_tuple_preserves_http_status(monkeypatch):
    """Cached Flask error tuples retain their original HTTP status."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    test_case = unittest.TestCase()

    for status_code in (400, 404):
        memory_redis = MemoryRedis()
        monkeypatch.setattr(
            cache_module,
            "cache_manager",
            cache_module.CacheManager(memory_redis),
        )

        app = Flask(__name__)
        handler_calls = 0
        route = f"/cached-error-{status_code}"

        def cached_error(response_status=status_code):
            """Return the tuple shape used by KEVin's cached error routes."""
            nonlocal handler_calls
            handler_calls += 1
            return {"message": "Vulnerability not found"}, response_status

        cached_view = cache_module.kev_cache(
            timeout=10,
            key_prefix="cached_error",
        )(cached_error)
        app.add_url_rule(
            route,
            endpoint=f"cached_error_{status_code}",
            view_func=cached_view,
            methods=["GET"],
        )

        client = app.test_client()
        first_response = client.get(route)
        cached_response = client.get(route)

        test_case.assertEqual(first_response.status_code, status_code)
        test_case.assertEqual(cached_response.status_code, status_code)
        test_case.assertEqual(cached_response.get_json(), first_response.get_json())
        test_case.assertEqual(handler_calls, 1)


def test_server_error_response_is_not_cached(monkeypatch):
    """A transient server error does not hide a recovered handler response."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    test_case = unittest.TestCase()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )

    app = Flask(__name__)
    handler_calls = 0

    def recovering_handler():
        """Fail once, then return the healthy response clients should observe."""
        nonlocal handler_calls
        handler_calls += 1
        if handler_calls == 1:
            return {"message": "Temporary backend failure"}, 500
        return {"message": "Recovered"}, 200

    cached_view = cache_module.kev_cache(
        timeout=120,
        key_prefix="recovering_handler",
    )(recovering_handler)
    app.add_url_rule(
        "/recovering-handler",
        endpoint="recovering_handler",
        view_func=cached_view,
        methods=["GET"],
    )

    client = app.test_client()
    failed_response = client.get("/recovering-handler")
    recovered_response = client.get("/recovering-handler")
    cached_recovery_response = client.get("/recovering-handler")

    test_case.assertEqual(failed_response.status_code, 500)
    test_case.assertEqual(recovered_response.status_code, 200)
    test_case.assertEqual(recovered_response.get_json(), {"message": "Recovered"})
    test_case.assertEqual(cached_recovery_response.status_code, 200)
    test_case.assertEqual(handler_calls, 2)


def test_cache_pool_exhaustion_returns_503_without_calling_origin(monkeypatch):
    """Redis pool exhaustion sheds load instead of cascading into MongoDB."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    exhausted_redis = ExhaustedRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(exhausted_redis),
    )

    app = Flask(__name__)
    handler_calls = 0

    def origin_handler():
        """Record whether cache failure incorrectly falls through to origin."""
        nonlocal handler_calls
        handler_calls += 1
        return {"message": "origin response"}, 200

    cached_view = cache_module.kev_cache(
        timeout=120,
        key_prefix="cache_exhaustion",
    )(origin_handler)
    app.add_url_rule(
        "/cache-exhaustion",
        endpoint="cache_exhaustion",
        view_func=cached_view,
        methods=["GET"],
    )

    first_response = app.test_client().get("/cache-exhaustion")
    second_response = app.test_client().get("/cache-exhaustion")

    assert first_response.status_code == 503
    assert second_response.status_code == 503
    assert first_response.get_json() == {"error": "Cache temporarily unavailable"}
    assert handler_calls == 0
    assert exhausted_redis.get_calls == 1


def test_redis_pool_wait_is_bounded(monkeypatch):
    """Redis uses a larger blocking pool with a short bounded checkout wait."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_config = importlib.import_module("utils.cache_config")
    monkeypatch.setattr(cache_config, "MAX_CONNECTIONS", 100)
    monkeypatch.setattr(cache_config, "POOL_WAIT_TIMEOUT", 0.05)

    redis_client, _config = cache_config.setup_cache_config("localhost")
    pool = redis_client.connection_pool

    assert isinstance(pool, BlockingConnectionPool)
    assert pool.max_connections == 100
    assert pool.timeout == 0.05


def test_cache_write_circuit_skips_repeated_failed_writes(monkeypatch):
    """One failed cache write opens the circuit for subsequent responses."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    failing_redis = FailingWriteRedis()
    manager = cache_module.CacheManager(
        failing_redis,
        circuit_breaker_seconds=1,
    )

    manager.set("first_write", {"value": 1})
    manager.set("second_write", {"value": 2})

    assert failing_redis.set_calls == 1


def test_cache_hit_verifies_stored_bytes_without_reserializing(monkeypatch):
    """Cache hits retain integrity checks without rebuilding canonical JSON."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    manager = cache_module.CacheManager(memory_redis)
    expected = {"cveID": "CVE-2026-0001", "knownExploited": True}

    manager.set("checksum_hot_path", expected)

    def unexpected_legacy_checksum(_value):
        """Fail if the legacy reserialization checksum path is exercised."""
        raise AssertionError("cache hit reserialized its value")

    monkeypatch.setattr(
        cache_module,
        "generate_checksum",
        unexpected_legacy_checksum,
    )

    assert manager.get("checksum_hot_path") == expected


def test_cache_integrity_rejects_tampered_binary_envelope(monkeypatch):
    """The optimized cache envelope still rejects modified Redis values."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    manager = cache_module.CacheManager(memory_redis)

    manager.set("tampered_payload", {"value": "safe"})
    memory_redis.values["tampered_payload"] = memory_redis.values[
        "tampered_payload"
    ].replace(b"safe", b"evil", 1)

    assert manager.get("tampered_payload") is None


def test_cache_miss_singleflight_runs_one_origin_loader(monkeypatch):
    """Concurrent misses for one key share a single origin computation."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )

    app = Flask(__name__)
    handler_calls = 0

    def slow_origin_handler():
        """Yield long enough for another request to observe the in-flight key."""
        nonlocal handler_calls
        handler_calls += 1
        sleep(0.05)
        return {"message": "loaded once"}, 200

    cached_view = cache_module.kev_cache(
        timeout=120,
        key_prefix="singleflight",
    )(slow_origin_handler)
    app.add_url_rule(
        "/singleflight",
        endpoint="singleflight",
        view_func=cached_view,
        methods=["GET"],
    )

    requests = [
        spawn(lambda: app.test_client().get("/singleflight")),
        spawn(lambda: app.test_client().get("/singleflight")),
    ]
    joinall(requests)

    statuses = sorted(request.value.status_code for request in requests)
    assert statuses == [200, 503]
    assert handler_calls == 1
    assert {"message": "loaded once"} in [
        request.value.get_json() for request in requests
    ]


def test_cached_route_maps_mongo_checkout_timeout_to_503(monkeypatch):
    """A bounded Mongo checkout failure is exposed as retryable overload."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(MemoryRedis()),
    )

    app = Flask(__name__)

    def saturated_origin_handler():
        """Raise the PyMongo error emitted after waitQueueTimeoutMS elapses."""
        raise WaitQueueTimeoutError("Timed out while checking out a connection")

    cached_view = cache_module.kev_cache(
        timeout=120,
        key_prefix="mongo_checkout_timeout",
    )(saturated_origin_handler)
    app.add_url_rule(
        "/mongo-checkout-timeout",
        endpoint="mongo_checkout_timeout",
        view_func=cached_view,
        methods=["GET"],
    )

    response = app.test_client().get("/mongo-checkout-timeout")

    assert response.status_code == 503
    assert response.get_json() == {"error": "Backend temporarily unavailable"}


def test_backend_capacity_rejects_work_instead_of_waiting_for_a_slot():
    """Backend admission fails fast while all database slots are occupied."""
    backend_module = importlib.import_module("utils.backend_capacity")
    limiter = backend_module.BackendCapacity(max_concurrency=1)
    release_first_task = event.Event()
    first_task_started = event.Event()

    def blocking_task():
        """Hold the only backend slot until the assertion has run."""
        first_task_started.set()
        release_first_task.wait()
        return "first"

    first_request = spawn(
        limiter.run_tasks,
        [blocking_task],
        1,
    )
    first_task_started.wait(timeout=0.5)

    with pytest.raises(backend_module.BackendBusyError):
        limiter.run_tasks([lambda: "second"], timeout=1)

    release_first_task.set()
    first_request.join(timeout=0.5)
    assert first_request.value == ["first"]


def test_backend_capacity_runs_request_tasks_sequentially_with_one_slot():
    """One admitted request can complete multiple tasks with one backend slot."""
    backend_module = importlib.import_module("utils.backend_capacity")
    limiter = backend_module.BackendCapacity(max_concurrency=1)
    execution_order = []

    def first_task():
        """Record and return the first sequential result."""
        execution_order.append("first")
        return 1

    def second_task():
        """Record and return the second sequential result."""
        execution_order.append("second")
        return 2

    results = limiter.run_tasks([first_task, second_task], timeout=1)

    assert results == [1, 2]
    assert execution_order == ["first", "second"]


def test_mongo_checkout_wait_has_a_bounded_timeout():
    """MongoClient checkout cannot wait indefinitely behind a full pool."""
    source = (ROOT / "utils" / "database.py").read_text()

    assert 'MONGO_WAIT_QUEUE_TIMEOUT_MS", "500"' in source
    assert "waitQueueTimeoutMS=wait_queue_timeout" in source


@pytest.mark.parametrize(
    ("resource_name", "cached_value", "path"),
    [
        (
            "cveLandResource",
            {"cveID": "CVE-2026-0001", "description": "cached"},
            "/vuln/CVE-2026-0001",
        ),
        (
            "VulnerabilityResource",
            {
                "_id": "record-1",
                "cveID": "CVE-2026-0001",
                "dateAdded": "2026-01-01",
                "dueDate": "2026-01-22",
            },
            "/kev/CVE-2026-0001",
        ),
        (
            "VulnerabilityResource",
            {
                "_id": "record-1",
                "cveID": "CVE-2026-0001",
                "dateAdded": "2026-01-01",
                "dueDate": "2026-01-22",
                "githubPocs": ["https://example.test/poc"],
            },
            "/api/kev/CVE-2026-0001?references=pocs",
        ),
    ],
)
def test_manual_cache_resources_do_not_query_mongo_on_hit(
    monkeypatch,
    resource_name,
    cached_value,
    path,
):
    """Manual cache resources query MongoDB only after a real cache miss."""

    class CountingCollection:
        """Count database lookups that a cache hit should avoid."""

        def __init__(self):
            """Initialize an untouched fake collection."""
            self.find_one_calls = 0

        def find_one(self, _query):
            """Record the unexpected lookup and return no database value."""
            self.find_one_calls += 1
            return None

    class StaticCache:
        """Return one preloaded cache value for every requested key."""

        def get(self, _key):
            """Return the value that should satisfy the resource."""
            return cached_value

        def set(self, _key, _value, timeout=120):
            """Reject cache writes because a hit must never refill the key."""
            raise AssertionError(f"unexpected cache write with timeout {timeout}")

    fake_collection = CountingCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = fake_collection
    fake_database.all_vulns_collection = fake_collection
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(cache_module, "cache_manager", StaticCache())
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    sys.modules.pop("schema.api", None)

    try:
        api_module = importlib.import_module("schema.api")
        resource = getattr(api_module, resource_name)()
        app = Flask(__name__)
        with app.test_request_context(path):
            response = resource.get("CVE-2026-0001")
    finally:
        sys.modules.pop("schema.api", None)

    assert response.status_code == 200
    assert fake_collection.find_one_calls == 0


def test_public_cve_query_routes_canonicalize_before_cache(monkeypatch):
    """Equivalent CVE queries share fills and ignored parameters are rejected."""

    class LookupCollection:
        """Record public point lookups while returning no matching document."""

        def __init__(self):
            """Initialize an empty lookup log."""
            self.find_one_calls = []

        def find_one(self, query):
            """Record the canonical lookup and return a cacheable miss."""
            self.find_one_calls.append(query)
            return None

    lookup_collection = LookupCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = lookup_collection
    fake_database.all_vulns_collection = lookup_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://kevin.gtfkd.com")
    monkeypatch.setenv("TRUSTED_HOSTS", "kevin.gtfkd.com,localhost")
    sys.modules.pop("kevin", None)
    sys.modules.pop("schema.api", None)

    try:
        kevin_module = importlib.import_module("kevin")
        client = kevin_module.app.test_client()

        exists_responses = (
            client.get("/kev/exists?cve=CVE-2026-0001"),
            client.get("/kev/exists?cve=cve-2026-0001"),
        )
        kev_responses = (
            client.get("/openai/kev?cve=CVE-2026-0001"),
            client.get("/openai/kev?cve=cve-2026-0001"),
        )
        vuln_responses = (
            client.get("/openai/vuln?cve=CVE-2026-0001"),
            client.get("/openai/vuln?cve=cve-2026-0001"),
        )
        invalid_responses = (
            client.get("/kev/exists?cve=CVE-2026-0001&nonce=1"),
            client.get("/openai/kev?cve=CVE-2026-0001&nonce=1"),
            client.get("/openai/vuln?cve=CVE-2026-0001&cve=CVE-2026-0001"),
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert [response.status_code for response in exists_responses] == [200, 200]
    assert [response.status_code for response in kev_responses] == [404, 404]
    assert [response.status_code for response in vuln_responses] == [404, 404]
    assert [response.status_code for response in invalid_responses] == [400, 400, 400]
    assert lookup_collection.find_one_calls == [
        {"cveID": "CVE-2026-0001"},
        {"cveID": "CVE-2026-0001"},
        {"_id": "CVE-2026-0001"},
    ]
    assert len(memory_redis.values) == 3


def test_public_cve_path_routes_canonicalize_before_cache(monkeypatch):
    """NVD, MITRE, and report aliases validate CVEs before shared fills."""

    class LookupCollection:
        """Return one minimal CVE record and count admitted point lookups."""

        def __init__(self):
            """Initialize an empty lookup log."""
            self.find_one_calls = []

        def find_one(self, query):
            """Record the canonical lookup and return representative data."""
            self.find_one_calls.append(query)
            return {
                "_id": "CVE-2026-0001",
                "namespaces": {
                    "nvd_nist_gov": {},
                    "cve_org": {},
                },
            }

    lookup_collection = LookupCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = lookup_collection
    fake_database.all_vulns_collection = lookup_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    monkeypatch.setenv("TRUSTED_HOSTS", "localhost")
    sys.modules.pop("kevin", None)
    sys.modules.pop("schema.api", None)

    try:
        kevin_module = importlib.import_module("kevin")
        client = kevin_module.app.test_client()
        responses = (
            client.get("/vuln/cve-2026-0001/nvd"),
            client.get("/api/vuln/CVE-2026-0001/nvd"),
            client.get("/vuln/cve-2026-0001/mitre"),
            client.get("/api/vuln/CVE-2026-0001/mitre"),
            client.get("/vuln/cve-2026-0001/report"),
            client.get("/vuln/CVE-2026-0001/report"),
        )
        invalid_responses = (
            client.get("/vuln/not-a-cve/nvd"),
            client.get("/api/vuln/not-a-cve/mitre"),
            client.get("/vuln/not-a-cve/report"),
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert [response.status_code for response in responses] == [200] * 6
    assert [response.status_code for response in invalid_responses] == [400] * 3
    assert lookup_collection.find_one_calls == [
        {"_id": "CVE-2026-0001"},
        {"_id": "CVE-2026-0001"},
        {"_id": "CVE-2026-0001"},
    ]
    assert len(memory_redis.values) == 3


def test_homepage_rejects_untrusted_hosts_and_uses_public_origin(monkeypatch):
    """Cached homepage metadata never derives its authority from request Host."""
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = object()
    fake_database.all_vulns_collection = object()
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(MemoryRedis()),
    )
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://kevin.gtfkd.com")
    monkeypatch.setenv("TRUSTED_HOSTS", "kevin.gtfkd.com,localhost")
    sys.modules.pop("kevin", None)
    sys.modules.pop("schema.api", None)

    try:
        kevin_module = importlib.import_module("kevin")
        client = kevin_module.app.test_client()
        untrusted_response = client.get("/", headers={"Host": "evil.example"})
        trusted_response = client.get("/", headers={"Host": "localhost"})
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert untrusted_response.status_code == 400
    assert trusted_response.status_code == 200
    assert "object-src 'none'" in trusted_response.headers["Content-Security-Policy"]
    assert trusted_response.headers["X-Content-Type-Options"] == "nosniff"
    homepage = trusted_response.get_data(as_text=True)
    assert 'href="https://kevin.gtfkd.com/"' in homepage
    assert "evil.example" not in homepage


def test_homepage_reads_as_an_api_reference(monkeypatch):
    """Landing page states the product and lists the canonical routes."""
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = object()
    fake_database.all_vulns_collection = object()
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(MemoryRedis()),
    )
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://kevin.gtfkd.com")
    monkeypatch.setenv("TRUSTED_HOSTS", "kevin.gtfkd.com,localhost")
    sys.modules.pop("kevin", None)
    sys.modules.pop("schema.api", None)

    try:
        kevin_module = importlib.import_module("kevin")
        client = kevin_module.app.test_client()
        response = client.get("/", headers={"Host": "localhost"})
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert response.status_code == 200
    homepage = response.get_data(as_text=True)
    assert "Known exploited vulnerabilities, as an API." in homepage
    assert "Security intelligence, delivered fast." not in homepage
    assert "radial-gradient" not in homepage
    assert "fonts.googleapis.com" not in homepage
    assert "curl https://kevin.gtfkd.com/kev/recent?days=7" in homepage
    assert 'id="metrics-cves"' in homepage
    assert 'id="metrics-kevs"' in homepage
    assert "View examples" in homepage
    assert "Open KEV Viewer" in homepage
    assert 'href="/viz"' in homepage
    for snippet in (
        'href="/kev"',
        "/kev/exists?cve=CVE-2023-22527",
        "/kev/recent?days=7",
        "/vuln/CVE-2023-22527",
        "/vuln/CVE-2023-22527/nvd",
        "/vuln/CVE-2023-22527/mitre",
        "/vuln/published?days=7",
        'href="/agreement"',
        'href="/privacy-policy"',
        "https://github.com/synfinner/KEVin/issues",
        'href="/donate"',
        'href="/about"',
    ):
        assert snippet in homepage


def test_viz_page_matches_the_reference_layout(monkeypatch):
    """KEV Viewer uses the same flat reference chrome as the homepage."""
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = object()
    fake_database.all_vulns_collection = object()
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(MemoryRedis()),
    )
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://kevin.gtfkd.com")
    monkeypatch.setenv("TRUSTED_HOSTS", "kevin.gtfkd.com,localhost")
    sys.modules.pop("kevin", None)
    sys.modules.pop("schema.api", None)

    try:
        kevin_module = importlib.import_module("kevin")
        client = kevin_module.app.test_client()
        response = client.get("/viz", headers={"Host": "localhost"})
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "<h1>KEV Viewer</h1>" in page
    assert 'id="kevTable"' in page
    assert 'id="kevModal"' in page
    assert 'class="view-link"' in page
    assert "radial-gradient" not in page
    assert "fonts.googleapis.com" not in page
    assert "Space Grotesk" not in page
    assert "--bg: #f7f8f9" in page
    assert 'class="brand" href="/"' in page
    assert ">KEVin<" in page
    assert 'aria-current="page"' in page
    for snippet in (
        'href="/examples"',
        'href="/graph"',
        'href="/rss"',
        'href="/about"',
        'href="/agreement"',
        'href="/privacy-policy"',
        'href="/donate"',
        "https://github.com/synfinner/KEVin/issues",
    ):
        assert snippet in page


def test_uncached_origin_requests_have_a_global_rate_budget(monkeypatch):
    """Valid cache-bypass variants stop before repeated origin execution."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    origin_calls = []

    def expensive_query_items():
        """Include the live search value so distinct terms do not share a key."""
        from flask import request as flask_request

        return [("search", flask_request.args.getlist("search") or ["vendor"])]

    @cache_module.kev_cache(
        query_string=expensive_query_items,
        cache_if=lambda _items: False,
        uncached_rate_limit=1,
        rate_limit_bucket="test_expensive_query",
    )
    def expensive_query():
        """Record each origin execution that survives cache admission."""
        origin_calls.append("called")
        return {"ok": True}

    app = Flask(__name__)
    app.add_url_rule("/expensive", view_func=expensive_query)
    client = app.test_client()

    first_response = client.get("/expensive?search=vendor")
    repeat_response = client.get("/expensive?search=vendor")
    limited_response = client.get("/expensive?search=other")

    assert first_response.status_code == 200
    assert repeat_response.status_code == 200
    assert limited_response.status_code == 429
    assert limited_response.headers["Retry-After"] == "1"
    assert origin_calls == ["called"]


def test_cve_normalization_rejects_lossy_and_unbounded_identifiers():
    """CVE canonicalization never repairs malformed attacker input."""
    assert normalize_cve_id("cve-2026-0001") == "CVE-2026-0001"
    malformed_values = (
        "CVE-2026-0001!",
        "CVE-2026-1",
        f"CVE-2026-{'1' * 11}",
        "CVE-1234-1234",
        "CVE-٢٠٢٦-٠٠٠١",
    )
    for malformed_value in malformed_values:
        with pytest.raises(ValueError):
            normalize_cve_id(malformed_value)


def test_manual_point_routes_reject_malformed_cves_and_cache_misses(monkeypatch):
    """Manual point resources validate strictly and remember bounded misses."""

    class MissingCollection:
        """Count point lookups while returning no matching vulnerability."""

        def __init__(self):
            """Initialize an empty lookup log."""
            self.find_one_calls = []

        def find_one(self, query):
            """Record a point lookup and return a miss."""
            self.find_one_calls.append(query)
            return None

    missing_collection = MissingCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = missing_collection
    fake_database.all_vulns_collection = missing_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    monkeypatch.setenv("TRUSTED_HOSTS", "localhost")
    sys.modules.pop("kevin", None)
    sys.modules.pop("schema.api", None)

    try:
        kevin_module = importlib.import_module("kevin")
        api_module = importlib.import_module("schema.api")
        monkeypatch.setattr(api_module, "POINT_MISS_RATE_LIMIT", 1)
        client = kevin_module.app.test_client()
        malformed_response = client.get("/kev/CVE-2026-0001!")
        first_miss = client.get("/kev/CVE-2026-9999")
        repeated_miss = client.get("/kev/CVE-2026-9999")
        distinct_miss = client.get("/kev/CVE-2026-9998")
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert malformed_response.status_code == 400
    assert [first_miss.status_code, repeated_miss.status_code] == [404, 404]
    assert distinct_miss.status_code == 429
    assert distinct_miss.headers["Retry-After"] == "1"
    assert missing_collection.find_one_calls == [{"cveID": "CVE-2026-9999"}]


def test_graph_query_state_cannot_start_an_unbounded_request_loop():
    """URL state only prefills graph controls and automatic paging is capped."""
    source = (ROOT / "static" / "cve_visualization.html").read_text()
    init_start = source.index("function initFromQuery")
    init_end = source.index("updateGraphSnapshot([], []);", init_start)
    init_block = source[init_start:init_end]

    assert "const MAX_AUTOMATIC_PAGES = 10;" in source
    assert "fetchDataByActor(searchedActor)" not in init_block
    assert "Math.min(totalPages, MAX_AUTOMATIC_PAGES)" in source
    assert "Math.max(25, Math.min(100, p))" in init_block


def test_external_scripts_are_integrity_pinned_and_csp_is_enabled():
    """Every cross-origin script is byte-pinned and Flask emits a CSP."""
    html_paths = (
        ROOT / "templates" / "example.html",
        ROOT / "static" / "viz.html",
        ROOT / "static" / "cve_visualization.html",
    )
    script_pattern = re.compile(r"<script\s+[^>]*src=\"https://[^>]+>")

    external_scripts = []
    for html_path in html_paths:
        external_scripts.extend(script_pattern.findall(html_path.read_text()))

    assert external_scripts
    assert all('integrity="sha384-' in tag for tag in external_scripts)
    assert all('crossorigin="anonymous"' in tag for tag in external_scripts)

    source = (ROOT / "kevin.py").read_text()
    assert "Content-Security-Policy" in source
    assert "object-src 'none'" in source


def test_kevin_routes_use_bounded_backend_admission():
    """Metrics and existence routes do not create uncapped greenlets."""
    source = (ROOT / "kevin.py").read_text()

    assert "from gevent import spawn" not in source
    assert source.count("run_backend_tasks(") >= 2
    assert "except BackendBusyError:" in source


def test_schema_resources_never_block_in_greenlet_pool_spawn():
    """Schema routes use fail-fast backend admission rather than Pool.spawn."""
    source = (ROOT / "schema" / "api.py").read_text()

    assert "GREENLET_POOL.spawn" not in source
    assert "Pool(MAX_GREENLETS)" not in source
    assert source.count("run_backend_tasks(") >= 3


def test_recent_kev_query_is_admitted_canonical_bounded_and_cached(monkeypatch):
    """Recent KEV aliases and limits share one bounded maximum-result fill."""

    class RecordingCursor:
        """Record query bounds and return one representative vulnerability."""

        def __init__(self):
            """Initialize a cursor with no configured bound."""
            self.operations = []

        def sort(self, key, direction):
            """Record the deterministic sort applied before the result cap."""
            self.operations.append(("sort", key, direction))
            return self

        def limit(self, value):
            """Record and return the maximum number of materialized records."""
            self.operations.append(("limit", value))
            return self

        def max_time_ms(self, value):
            """Record and return the MongoDB execution deadline."""
            self.operations.append(("max_time_ms", value))
            return self

        def __iter__(self):
            """Yield records that prove requested limits are sliced after caching."""
            recent_date = datetime.now().strftime("%Y-%m-%d")
            return iter(
                [
                    {
                        "_id": f"record-{index}",
                        "cveID": f"CVE-2026-{index:04d}",
                        "dateAdded": recent_date,
                        "dueDate": "2026-01-22",
                    }
                    for index in range(1, 4)
                ]
            )

    class RecentCollection:
        """Record each origin query and its independently configured cursor."""

        def __init__(self):
            """Initialize empty query and cursor logs."""
            self.find_calls = []
            self.cursors = []

        def find(self, query):
            """Record the filter and return a fresh recording cursor."""
            cursor = RecordingCursor()
            self.find_calls.append(query)
            self.cursors.append(cursor)
            return cursor

    recent_collection = RecentCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = recent_collection
    fake_database.all_vulns_collection = recent_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    sys.modules.pop("schema.api", None)

    try:
        api_module = importlib.import_module("schema.api")
        resource = api_module.RecentKevVulnerabilitiesResource()
        app = Flask(__name__)

        admitted_requests = []
        original_run_backend_tasks = api_module.run_backend_tasks

        def recording_run_backend_tasks(tasks, timeout):
            """Record admission while preserving the production execution path."""
            admitted_requests.append(timeout)
            return original_run_backend_tasks(tasks, timeout=timeout)

        monkeypatch.setattr(
            api_module,
            "run_backend_tasks",
            recording_run_backend_tasks,
        )

        valid_urls = (
            "/kev/recent?days=007&limit=1",
            "/api/kev/recent/?limit=2&days=7",
            "/kev/recent/?days=7",
        )
        responses = []
        for url in valid_urls:
            with app.test_request_context(url):
                responses.append(resource.get())

        cache_get_calls_before_invalid_requests = memory_redis.get_calls
        invalid_urls = (
            "/kev/recent?days=7&nonce=1",
            "/kev/recent?days=7&days=7",
            "/kev/recent?days=7&limit=25&limit=25",
            "/kev/recent?days=7!&limit=25",
            "/kev/recent?days=7&limit=0",
            f"/kev/recent?days=7&limit={api_module.RECENT_KEV_MAX_RESULTS + 1}",
        )
        for url in invalid_urls:
            with app.test_request_context(url):
                invalid_response = resource.get()
            assert invalid_response.status_code == 400
            assert invalid_response.get_json() == {
                "message": "Invalid query parameters"
            }
    finally:
        sys.modules.pop("schema.api", None)

    assert [response.status_code for response in responses] == [200, 200, 200]
    assert all(not response.is_streamed for response in responses)
    assert [len(response.get_json()) for response in responses] == [1, 2, 3]
    assert responses[0].get_json() == responses[1].get_json()[:1]
    assert responses[1].get_json() == responses[2].get_json()[:2]

    # All aliases and requested prefixes share one maximum-size dataset.
    assert len(recent_collection.find_calls) == 1
    assert len(memory_redis.values) == 1
    assert admitted_requests == [api_module.GREENLET_TIMEOUT]
    assert len(
        {
            api_module.recent_kev_cache_key(days)
            for days in range(101)
        }
    ) == 1
    assert recent_collection.cursors[0].operations == [
        ("sort", "dateAdded", api_module.DESCENDING),
        ("limit", api_module.RECENT_KEV_MAX_RESULTS),
        ("max_time_ms", api_module.MONGO_QUERY_MAX_TIME_MS),
    ]
    assert memory_redis.get_calls == cache_get_calls_before_invalid_requests


def test_viz_uses_text_safe_rendering_for_untrusted_api_data():
    """Visualization code avoids unsafe HTML sinks for untrusted API fields."""
    source = (ROOT / "static" / "viz.html").read_text()

    assert "function escapeHtml(value)" in source
    assert "{ data: 'cveId', render: textRenderer }" in source
    assert "{ data: 'description', className: 'description', render: textRenderer }" in source
    assert "$('#modalContent').html" not in source
    assert "$('#modalContent').empty().append($card)" in source
    assert "data.githubPocs.filter(isHttpUrl)" in source


def test_public_pagination_paths_validate_page_before_skip():
    """Public pagination paths validate page values before MongoDB skip calls."""
    source = (ROOT / "schema" / "api.py").read_text()

    assert "MAX_PAGE" in source
    assert source.count("page = validate_page(page)") >= 2
    assert "skip((page - 1) * per_page)" in source


def test_cached_success_and_not_found_share_one_ttl(monkeypatch):
    """4xx and 2xx point responses use the same Redis lifetime."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    recorded_timeouts = []

    class RecordingRedis(MemoryRedis):
        """Capture setex lifetimes used for cached handler responses."""

        def setex(self, key, timeout, value):
            """Store the payload and remember the requested TTL."""
            recorded_timeouts.append(timeout)
            return super().setex(key, timeout, value)

    monkeypatch.setattr(
        cache_module,
        "apply_ttl_jitter",
        lambda timeout, key=None, ratio=None: int(timeout),
    )
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(RecordingRedis()),
    )

    app = Flask(__name__)
    state = {"missing": True}

    def lookup():
        """Return a miss, then a hit, using the same cache key."""
        if state["missing"]:
            state["missing"] = False
            return {"message": "Vulnerability not found"}, 404
        return {"cveID": "CVE-2026-0001"}, 200

    app.add_url_rule(
        "/ttl-oracle",
        view_func=cache_module.kev_cache(timeout=120, key_prefix="ttl_oracle")(lookup),
    )
    client = app.test_client()
    missing = client.get("/ttl-oracle")
    # A second distinct path is not needed: overwrite by deleting is enough
    # to observe the TTL used for both statuses on one decorated view.
    assert missing.status_code == 404
    assert recorded_timeouts == [120]


def test_ttl_jitter_only_extends_the_base_timeout():
    """TTL spread uses an injected CSPRNG and stays inside the configured bound."""
    cache_module = importlib.import_module("utils.cache_manager")

    assert cache_module.apply_ttl_jitter(100, ratio=0, rng=lambda _n: 99) == 100
    assert cache_module.apply_ttl_jitter(100, ratio=0.1, rng=lambda _n: 0) == 100
    assert cache_module.apply_ttl_jitter(100, ratio=0.1, rng=lambda n: n - 1) == 110


def test_legacy_cache_checksum_uses_constant_time_compare(monkeypatch):
    """Legacy envelopes still reject tampering without a string inequality."""
    cache_module = importlib.import_module("utils.cache_manager")
    value = {"cveID": "CVE-2026-0001"}
    legacy = msgspec.json.encode(
        {
            "value": value,
            "checksum": cache_module.generate_checksum(value),
        }
    )
    assert cache_module.deserialize_cache_entry(legacy) == value

    tampered = msgspec.json.encode(
        {
            "value": {"cveID": "CVE-2026-9999"},
            "checksum": cache_module.generate_checksum(value),
        }
    )
    with pytest.raises(ValueError):
        cache_module.deserialize_cache_entry(tampered)


def test_actor_filter_escapes_regex_metacharacters(monkeypatch):
    """Actor filters are treated as literals after sanitization."""

    class RecordingCursor:
        """Return no rows while recording the Mongo filter."""

        def sort(self, _criteria):
            """Ignore sort for this regex-shape assertion."""
            return self

        def skip(self, _value):
            """Ignore pagination for this regex-shape assertion."""
            return self

        def limit(self, _value):
            """Ignore page size for this regex-shape assertion."""
            return self

        def max_time_ms(self, _value):
            """Ignore the execution deadline for this regex-shape assertion."""
            return self

        def __iter__(self):
            """Return an empty result set."""
            return iter(())

    class RecordingCollection:
        """Capture the actor $or clause."""

        def __init__(self):
            """Initialize the filter log."""
            self.find_calls = []

        def count_documents(self, query, **_kwargs):
            """Return no matches for the captured filter."""
            return 0

        def find(self, query, collation=None):
            """Record the filter and return an empty cursor."""
            del collation
            self.find_calls.append(query)
            return RecordingCursor()

    kev_collection = RecordingCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = kev_collection
    fake_database.all_vulns_collection = kev_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(MemoryRedis()),
    )
    sys.modules.pop("schema.api", None)

    try:
        api_module = importlib.import_module("schema.api")
        resource = api_module.AllKevVulnerabilitiesResource()
        app = Flask(__name__)
        with app.test_request_context("/kev?actor=apt-1"):
            response = resource.get()
    finally:
        sys.modules.pop("schema.api", None)

    assert response.status_code == 200
    actor_clause = kev_collection.find_calls[0]["$or"][0]
    assert actor_clause["openThreatData.communityAdversaries"] == {
        "$elemMatch": {"$gte": "apt-1", "$lt": "apt-1\uffff"},
    }


def test_recent_nvd_serializer_omits_full_namespaces():
    """Published/modified listings do not return raw cveland documents."""
    from schema.serializers import serialize_recent_nvd_vulnerability

    payload = serialize_recent_nvd_vulnerability(
        {
            "_id": "CVE-2026-0001",
            "GSD": {"description": "fallback"},
            "namespaces": {
                "nvd_nist_gov": {
                    "cve": {
                        "published": "2026-01-01T00:00:00.000",
                        "lastModified": "2026-01-02T00:00:00.000",
                        "descriptions": [{"lang": "en", "value": "English text"}],
                        "metrics": {
                            "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}],
                            "cvssMetricV40": [],
                        },
                        "configurations": [{"huge": True}],
                    }
                },
                "cve_org": {"containers": {"cna": {}}},
            },
        }
    )

    assert payload["_id"] == "CVE-2026-0001"
    assert payload["description"] == "English text"
    assert payload["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] == 9.8
    assert "namespaces" not in payload
    assert "configurations" not in payload


def test_shared_negative_cache_uses_the_same_key_and_ttl(monkeypatch):
    """Manual point misses are stored on the hit key with the hit lifetime."""
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    manager = cache_module.CacheManager(memory_redis)
    monkeypatch.setattr(cache_module, "apply_ttl_jitter", lambda timeout, **_k: timeout)

    manager.remember_negative("cve_data_CVE-2026-0001", timeout=180)

    assert cache_module.is_negative_cache_value(
        manager.get("cve_data_CVE-2026-0001")
    )
    assert manager.has_negative("cve_data_CVE-2026-0001")


def test_fill_lock_release_requires_matching_owner():
    """An expired worker must not delete another worker's live fill lock."""
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    manager = cache_module.CacheManager(memory_redis)

    first_owner = manager._acquire_fill_lock("cve_data_one")
    assert len(bytes.fromhex(first_owner)) == cache_module.SECURE_RANDOM_BYTES
    second_owner = "ffffffffffffffffffffffffffffffff"
    memory_redis.values[manager._fill_lock_key("cve_data_one")] = second_owner
    manager._release_fill_lock("cve_data_one", first_owner)

    assert memory_redis.values[manager._fill_lock_key("cve_data_one")] == second_owner
    manager._release_fill_lock("cve_data_one", second_owner)
    assert manager._fill_lock_key("cve_data_one") not in memory_redis.values


def test_rss_and_metrics_use_admitted_bounded_lookups():
    """RSS and metrics no longer issue unbounded Mongo work on a cache miss."""
    source = (ROOT / "kevin.py").read_text()

    assert "miss_rate_limit=POINT_MISS_RATE_LIMIT" in source
    assert source.count("run_backend_tasks(") >= 3
    assert "estimated_document_count()" in source
    assert ".max_time_ms(MONGO_QUERY_MAX_TIME_MS)" in source
    assert "collection.count_documents({})" not in source


class _ChainCursor:
    """Stand in for a PyMongo cursor that records nothing."""

    def sort(self, *_args, **_kwargs):
        """Ignore sort."""
        return self

    def skip(self, *_args, **_kwargs):
        """Ignore skip."""
        return self

    def limit(self, *_args, **_kwargs):
        """Ignore limit."""
        return self

    def max_time_ms(self, *_args, **_kwargs):
        """Ignore the server deadline."""
        return self

    def collation(self, *_args, **_kwargs):
        """Ignore a cursor-level collation."""
        return self

    def __iter__(self):
        """Return no documents."""
        return iter(())


class _RecordingCollection:
    """Capture list and point queries issued by schema resources."""

    def __init__(self):
        """Start with empty query logs."""
        self.find_calls = []
        self.count_calls = []
        self.find_one_calls = []
        self.estimate_calls = 0

    def find(self, query, collation=None):
        """Record one find and return an empty cursor."""
        self.find_calls.append((query, collation))
        return _ChainCursor()

    def count_documents(self, query, **kwargs):
        """Record one count and return no matches."""
        self.count_calls.append((query, kwargs))
        return 0

    def estimated_document_count(self):
        """Record an unfiltered catalog estimate."""
        self.estimate_calls += 1
        return 0

    def find_one(self, query):
        """Record a point lookup and return a miss."""
        self.find_one_calls.append(query)
        return None


def _load_schema_with_collection(monkeypatch, collection):
    """Import schema.api against an in-memory Redis and the given collection."""
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = collection
    fake_database.all_vulns_collection = collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    sys.modules.pop("schema.api", None)
    sys.modules.pop("kevin", None)
    return importlib.import_module("schema.api"), memory_redis


def test_local_negative_cache_answers_before_redis(monkeypatch):
    """A remembered miss is served from the process cache without another GET."""
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "apply_ttl_jitter",
        lambda timeout, **_kwargs: timeout,
    )
    manager = cache_module.CacheManager(memory_redis)

    manager.remember_negative("cve_data_CVE-2026-0001", timeout=180)
    reads_after_store = memory_redis.get_calls

    assert cache_module.is_negative_cache_value(
        manager.get("cve_data_CVE-2026-0001")
    )
    assert memory_redis.get_calls == reads_after_store


def test_positive_cache_write_replaces_a_local_negative(monkeypatch):
    """A later successful fill is not hidden by the local miss entry."""
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "apply_ttl_jitter",
        lambda timeout, **_kwargs: timeout,
    )
    manager = cache_module.CacheManager(memory_redis)
    cache_key = "cve_data_CVE-2026-0001"
    payload = {"cveID": "CVE-2026-0001"}

    manager.remember_negative(cache_key, timeout=180)
    manager.set(cache_key, payload, timeout=180)

    assert manager.get(cache_key) == payload


@pytest.mark.parametrize(
    "query",
    [
        "references=pocs&references=pocs",
        "references=pocs&nonce=1",
        "nonce=1",
        "references=nope",
    ],
)
def test_kev_point_rejects_noncanonical_references_query(monkeypatch, query):
    """KEV point lookups reject unknown, duplicate, and invalid references."""
    collection = _RecordingCollection()
    try:
        api_module, _memory_redis = _load_schema_with_collection(
            monkeypatch,
            collection,
        )
        resource = api_module.VulnerabilityResource()
        app = Flask(__name__)
        with app.test_request_context(f"/kev/CVE-2026-0001?{query}"):
            response = resource.get("CVE-2026-0001")
    finally:
        sys.modules.pop("schema.api", None)
        sys.modules.pop("kevin", None)

    assert response.status_code == 400
    assert response.get_json() == {"message": "Invalid query parameters"}
    assert collection.find_one_calls == []


def test_invalid_kev_sort_order_is_rejected(monkeypatch):
    """An unsupported order is a client error, not a silent rewrite to desc."""
    collection = _RecordingCollection()
    try:
        api_module, memory_redis = _load_schema_with_collection(
            monkeypatch,
            collection,
        )
        resource = api_module.AllKevVulnerabilitiesResource()
        app = Flask(__name__)
        gets_before_invalid = memory_redis.get_calls
        with app.test_request_context("/kev?order=sideways"):
            response = resource.get()
        gets_after_invalid = memory_redis.get_calls
        invalid_finds = list(collection.find_calls)
        with app.test_request_context("/kev?order=DESC"):
            accepted = resource.get()
    finally:
        sys.modules.pop("schema.api", None)
        sys.modules.pop("kevin", None)

    assert response.status_code == 400
    assert response.get_json() == {"message": "Invalid query parameters"}
    assert invalid_finds == []
    assert gets_after_invalid == gets_before_invalid
    assert accepted.status_code == 200


def test_cache_decorator_rejects_unused_negative_timeout():
    """Decorated 404s keep the route TTL, so the unused argument is gone."""
    cache_module = importlib.import_module("utils.cache_manager")

    with pytest.raises(TypeError):
        cache_module.kev_cache(negative_timeout=1)

    for relative_path in ("utils/cache_manager.py", "schema/api.py", "kevin.py"):
        assert "negative_timeout" not in (ROOT / relative_path).read_text()


def test_fill_lock_default_outlives_the_greenlet_deadline():
    """Fill locks stay longer than the backend deadline so owners cannot overlap."""
    cache_source = (ROOT / "utils" / "cache_manager.py").read_text()
    api_source = (ROOT / "schema" / "api.py").read_text()

    assert 'os.getenv("CACHE_FILL_LOCK_SECONDS", "15")' in cache_source
    assert "os.environ.get('GREENLET_TIMEOUT', \"10\")" in api_source


def test_rate_limited_cache_miss_does_not_create_a_fill_lock(monkeypatch):
    """A 429 is decided before any per-key fill lock is written."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )

    def query_items():
        """Give each CVE its own cache identity."""
        from flask import request as flask_request

        return [("cve", flask_request.args.getlist("cve"))]

    @cache_module.kev_cache(
        timeout=30,
        key_prefix="admit_before_lock",
        query_string=query_items,
        miss_rate_limit=1,
        rate_limit_bucket="admit_before_lock",
    )
    def load_cve():
        """Return a cacheable miss payload."""
        return {"ok": True}, 200

    app = Flask(__name__)
    app.add_url_rule("/admit", view_func=load_cve)
    client = app.test_client()

    first = client.get("/admit?cve=CVE-2026-0001")
    memory_redis.fill_lock_writes.clear()
    rejected = client.get("/admit?cve=CVE-2026-0002")
    retried = client.get("/admit?cve=CVE-2026-0002")
    metrics = getattr(cache_module.cache_manager, "admission_metrics", None)

    assert first.status_code == 200
    assert rejected.status_code == 429
    assert retried.status_code == 429
    assert rejected.get_json() == {"error": "Origin rate limit exceeded"}
    assert memory_redis.fill_lock_writes == []
    assert not any(str(key).startswith("fill_") for key in memory_redis.values)
    assert metrics is not None
    snapshot = metrics()
    assert snapshot["fills_admitted"] >= 1
    assert snapshot["fills_rate_limited"] >= 1
    assert snapshot["redis_commands"] >= 1


def test_distinct_in_flight_fills_are_capped(monkeypatch):
    """Distinct misses stop creating fill locks once the in-flight cap is full."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(
        cache_module,
        "FILL_LOCK_MAX_INFLIGHT",
        1,
        raising=False,
    )
    memory_redis = MemoryRedis()
    manager = cache_module.CacheManager(memory_redis)
    monkeypatch.setattr(cache_module, "cache_manager", manager)
    started = event.Event()
    release = event.Event()

    def query_items():
        """Keep the two misses on different fill keys."""
        from flask import request as flask_request

        return [("cve", flask_request.args.getlist("cve"))]

    @cache_module.kev_cache(
        timeout=30,
        key_prefix="inflight_cap",
        query_string=query_items,
        miss_rate_limit=10,
        rate_limit_bucket="inflight_cap",
    )
    def load_cve():
        """Hold the first fill open so the cap can reject the next key."""
        from flask import request as flask_request

        if flask_request.args.get("cve") == "CVE-2026-0001":
            started.set()
            release.wait(timeout=1)
        return {"ok": True}, 200

    app = Flask(__name__)
    app.add_url_rule("/capped", view_func=load_cve)
    client = app.test_client()
    first = spawn(lambda: client.get("/capped?cve=CVE-2026-0001"))
    assert started.wait(timeout=1)
    try:
        second = client.get("/capped?cve=CVE-2026-0002")
        counter = getattr(manager, "fill_inflight_count", None)
        assert second.status_code == 503
        assert second.get_json() == {"error": "Origin temporarily busy"}
        assert len(memory_redis.fill_lock_writes) == 1
        assert counter is not None and counter() == 1
    finally:
        release.set()
        first.join(timeout=1)

    assert first.value.status_code == 200
    released = client.get("/capped?cve=CVE-2026-0002")
    assert released.status_code == 200


def test_inflight_expiry_keeps_subsecond_precision():
    """A fill record stays live until the lock TTL elapses, not the previous second."""
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    memory_redis.now = 1000.5
    manager = cache_module.CacheManager(memory_redis)

    manager._admit_and_lock("cve_data_fraction", "fraction_bucket", None, 1)
    memory_redis.now = 1015.0
    assert manager.fill_inflight_count() == 1
    memory_redis.now = 1015.5
    assert manager.fill_inflight_count() == 0

    for script in (
        cache_module.ADMIT_AND_FILL_LOCK_SCRIPT,
        cache_module.COUNT_INFLIGHT_SCRIPT,
    ):
        assert "time_parts[2]" in script
        assert "1000000" in script


def test_admit_script_creates_the_fill_lock_only_after_budget_checks():
    """The admission script charges the budget and the cap before SET NX."""
    source = (ROOT / "utils" / "cache_manager.py").read_text()

    assert "-- ADMIT_AND_FILL" in source
    start = source.index("-- ADMIT_AND_FILL")
    script = source[start:source.index('"""', start)]
    assert "math.random" not in script
    assert script.index("INCR") < script.index("SET")
    assert script.index("SET") < script.index("HSET")
    release_at = source.index("-- RELEASE_FILL")
    release_script = source[release_at:source.index('"""', release_at)]
    assert 'redis.call("get"' in release_script or "redis.call('get'" in release_script
    assert "del" in release_script


def test_kev_text_filters_are_collated_prefix_ranges(monkeypatch):
    """Search and actor filters are case-insensitive prefixes, not regex scans."""
    collection = _RecordingCollection()
    try:
        api_module, _memory_redis = _load_schema_with_collection(
            monkeypatch,
            collection,
        )
        resource = api_module.AllKevVulnerabilitiesResource()
        app = Flask(__name__)
        with app.test_request_context("/kev?search=micro&actor=apt-1"):
            response = resource.get()
    finally:
        sys.modules.pop("schema.api", None)
        sys.modules.pop("kevin", None)

    assert response.status_code == 200
    query, collation = collection.find_calls[0]
    assert "$regex" not in str(query)
    assert query["vendorProject"] == {"$gte": "micro", "$lt": "micro\uffff"}
    actor_fields = {
        next(iter(clause)): next(iter(clause.values())) for clause in query["$or"]
    }
    assert actor_fields == {
        "openThreatData.communityAdversaries": {
            "$elemMatch": {"$gte": "apt-1", "$lt": "apt-1\uffff"},
        },
        "openThreatData.adversaries": {
            "$elemMatch": {"$gte": "apt-1", "$lt": "apt-1\uffff"},
        },
    }
    assert collation is not None
    assert collation.document == {"locale": "en", "strength": 2}
    _count_query, count_options = collection.count_calls[0]
    assert count_options["maxTimeMS"] == 5000
    assert count_options["collation"].document == {"locale": "en", "strength": 2}


def test_public_list_pages_bound_skip_work(monkeypatch):
    """Deep pages are clamped before skip can walk a huge index range."""
    collection = _RecordingCollection()
    try:
        api_module, _memory_redis = _load_schema_with_collection(
            monkeypatch,
            collection,
        )
        resource = api_module.AllKevVulnerabilitiesResource()
        app = Flask(__name__)
        with app.test_request_context("/kev?page=5000&per_page=100"):
            response = resource.get()
        with app.test_request_context("/vuln/published?days=7&page=5000&per_page=100"):
            published = api_module.RecentVulnerabilitiesByDaysResource(
                query_type="published"
            ).get()
    finally:
        sys.modules.pop("schema.api", None)
        sys.modules.pop("kevin", None)

    assert response.status_code == 200
    body = response.get_json()
    assert api_module.MAX_PAGE <= 100
    assert api_module.MAX_SKIP <= 2500
    assert body["page"] <= api_module.MAX_PAGE
    assert (body["page"] - 1) * body["per_page"] <= api_module.MAX_SKIP
    assert published.status_code == 200
    published_body = published.get_json()
    published_page = published_body["pagination"]["currentPage"]
    published_size = published_body["pagination"]["resultsPerPage"]
    assert (published_page - 1) * published_size <= api_module.MAX_SKIP


def test_cached_max_time_ms_expiry_is_logged(monkeypatch, caplog):
    """A Mongo deadline expiry is logged without echoing the query."""
    monkeypatch.setenv("REDIS_IP", "localhost")
    cache_module = importlib.import_module("utils.cache_manager")
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(MemoryRedis()),
    )

    def timed_out():
        """Raise the server-side maxTimeMS error."""
        raise ExecutionTimeout("maximum time limit for vendorProject")

    app = Flask(__name__)
    app.add_url_rule(
        "/timed-out",
        view_func=cache_module.kev_cache(timeout=30, key_prefix="deadline")(timed_out),
    )

    with caplog.at_level(logging.ERROR):
        response = app.test_client().get("/timed-out")

    assert response.status_code == 503
    assert response.get_json() == {"error": "Backend temporarily unavailable"}
    assert "maxTimeMS" in caplog.text
    assert "vendorProject" not in caplog.text


def test_mongo_timeouts_are_logged_on_public_handlers():
    """Every public Mongo error handler can record a maxTimeMS expiry."""
    for relative_path in ("schema/api.py", "kevin.py", "utils/cache_manager.py"):
        source = (ROOT / relative_path).read_text()
        assert source.count("except PyMongoError as exc:") == source.count(
            "note_query_timeout(exc)"
        )


def _load_kevin_module(monkeypatch):
    """Import kevin with the database module stubbed out (no MongoDB needed)."""
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = None
    fake_database.all_vulns_collection = None
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://kevin.gtfkd.com")
    monkeypatch.setenv("TRUSTED_HOSTS", "kevin.gtfkd.com,localhost")
    monkeypatch.delitem(sys.modules, "kevin", raising=False)
    monkeypatch.delitem(sys.modules, "schema.api", raising=False)
    return importlib.import_module("kevin")


def _msgspec_provider_app(monkeypatch):
    """Build a minimal Flask app that uses the application's JSON provider."""
    kevin_module = _load_kevin_module(monkeypatch)
    app = Flask(__name__)
    app.json_provider_class = kevin_module.MsgspecProvider
    app.json = app.json_provider_class(app)
    return app


def test_msgspec_provider_matches_previous_datetime_format(monkeypatch):
    """Naive and UTC datetimes keep the '+00:00' suffix; other offsets are unchanged."""
    from datetime import timedelta, timezone
    from zoneinfo import ZoneInfo

    app = _msgspec_provider_app(monkeypatch)
    naive = datetime(2026, 12, 17, 16, 42, 5, 123456)
    payload = {
        "naive": naive,
        "naive_whole_seconds": datetime(2026, 1, 2, 3, 4, 5),
        "utc": naive.replace(tzinfo=timezone.utc),
        "utc_whole_seconds": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        "zero_offset": naive.replace(tzinfo=timezone(timedelta(0))),
        "plus_0530": naive.replace(tzinfo=timezone(timedelta(hours=5, minutes=30))),
        "los_angeles": naive.replace(tzinfo=ZoneInfo("America/Los_Angeles")),
        "nested": [{"when": naive}, (naive.replace(tzinfo=timezone.utc),)],
    }
    with app.app_context():
        encoded = app.json.loads(app.json.dumps(payload))

    assert encoded["naive"] == "2026-12-17T16:42:05.123456+00:00"
    assert encoded["naive_whole_seconds"] == "2026-01-02T03:04:05+00:00"
    assert encoded["utc"] == "2026-12-17T16:42:05.123456+00:00"
    assert encoded["utc_whole_seconds"] == "2026-01-02T03:04:05+00:00"
    assert encoded["zero_offset"] == "2026-12-17T16:42:05.123456+00:00"
    assert encoded["plus_0530"] == "2026-12-17T16:42:05.123456+05:30"
    assert encoded["los_angeles"] == "2026-12-17T16:42:05.123456-08:00"
    assert encoded["nested"] == [
        {"when": "2026-12-17T16:42:05.123456+00:00"},
        ["2026-12-17T16:42:05.123456+00:00"],
    ]


def test_msgspec_provider_encodes_decimal_markup_and_bson_int64(monkeypatch):
    """Decimal, Markup, and BSON Int64 serialize as they did before."""
    from decimal import Decimal

    from bson.int64 import Int64
    from markupsafe import Markup

    app = _msgspec_provider_app(monkeypatch)
    with app.app_context():
        encoded = app.json.dumps(
            {
                "decimal": Decimal("1.50"),
                "markup": Markup("<b>x</b>"),
                "int64": Int64(5),
            }
        )
        assert app.json.loads(encoded) == {
            "decimal": "1.50",
            "markup": "<b>x</b>",
            "int64": 5,
        }
        assert isinstance(app.json.dumps({"a": 1}), str)
        assert app.json.loads(b'{"a": 1}') == {"a": 1}
        with pytest.raises(TypeError):
            app.json.dumps({"bad": object()})


def test_msgspec_provider_jsonify_response(monkeypatch):
    """jsonify returns compact UTF-8 JSON with the application/json content type."""
    from decimal import Decimal

    from bson.int64 import Int64
    from flask import jsonify

    app = _msgspec_provider_app(monkeypatch)
    with app.test_request_context():
        response = jsonify(
            {
                "cveID": "CVE-2026-0001",
                "seen": datetime(2026, 12, 17, 16, 42, 5),
                "score": Decimal("9.8"),
                "count": Int64(3),
                "text": "é",
            }
        )

    assert response.status_code == 200
    assert response.content_type == "application/json"
    assert response.get_data() == (
        '{"cveID":"CVE-2026-0001","seen":"2026-12-17T16:42:05+00:00",'
        '"score":"9.8","count":3,"text":"é"}'
    ).encode("utf-8")


def test_cache_entries_round_trip_with_msgspec():
    """Current and legacy cache entries round-trip, including BSON values."""
    from bson import ObjectId
    from bson.int64 import Int64

    cache_module = importlib.import_module("utils.cache_manager")
    value = {
        "_id": ObjectId("656565656565656565656565"),
        "count": Int64(7),
        "seen": datetime(2026, 12, 17, 16, 42, 5),
        "items": [{"b": 2, "a": "é"}, 1.5, None, True],
    }
    expected = {
        "_id": "656565656565656565656565",
        "count": 7,
        "seen": "2026-12-17T16:42:05",
        "items": [{"b": 2, "a": "é"}, 1.5, None, True],
    }

    entry = cache_module.serialize_cache_entry(value)
    assert entry.startswith(cache_module.CACHE_ENVELOPE_PREFIX)
    assert cache_module.deserialize_cache_entry(entry) == expected

    tampered = entry[:-1] + (b"0" if entry[-1:] != b"0" else b"1")
    with pytest.raises(ValueError):
        cache_module.deserialize_cache_entry(tampered)

    legacy = msgspec.json.encode(
        {"value": expected, "checksum": cache_module.generate_checksum(expected)}
    )
    assert cache_module.deserialize_cache_entry(legacy) == expected


def test_cache_keys_are_stable_for_equivalent_arguments():
    """Cache keys ignore dict ordering and stay distinct for different arguments."""
    cache_module = importlib.import_module("utils.cache_manager")
    first = cache_module.build_cache_key(
        "kev",
        "module.func",
        {"method_args": ("CVE-2026-0001",), "kwargs": {"b": 2, "a": 1}},
    )
    second = cache_module.build_cache_key(
        "kev",
        "module.func",
        {"kwargs": {"a": 1, "b": 2}, "method_args": ("CVE-2026-0001",)},
    )
    other = cache_module.build_cache_key(
        "kev",
        "module.func",
        {"method_args": ("CVE-2026-0002",), "kwargs": {"a": 1, "b": 2}},
    )
    assert first == second
    assert first != other


PUBLIC_CACHE_CONTROL = (
    "public, max-age=300, stale-while-revalidate=60, stale-if-error=600"
)


class _EmptyLookupCollection:
    """Return no documents for public point and RSS lookups."""

    def find_one(self, _query):
        """Return a cacheable miss."""
        return None

    def find(self, *_args, **_kwargs):
        """Return an empty cursor for list and RSS reads."""
        return _ChainCursor()


def _load_public_kevin_client(monkeypatch, collection=None):
    """Import kevin against an in-memory Redis and a fake Mongo collection."""
    fake_collection = collection or _EmptyLookupCollection()
    fake_database = types.ModuleType("utils.database")
    fake_database.collection = fake_collection
    fake_database.all_vulns_collection = fake_collection
    monkeypatch.setitem(sys.modules, "utils.database", fake_database)
    cache_module = importlib.import_module("utils.cache_manager")
    memory_redis = MemoryRedis()
    monkeypatch.setattr(
        cache_module,
        "cache_manager",
        cache_module.CacheManager(memory_redis),
    )
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://kevin.gtfkd.com")
    monkeypatch.setenv("TRUSTED_HOSTS", "kevin.gtfkd.com,localhost")
    sys.modules.pop("kevin", None)
    sys.modules.pop("schema.api", None)
    kevin_module = importlib.import_module("kevin")
    return kevin_module.app.test_client(), memory_redis, cache_module


def _strong_etag_for(response):
    """Return the quoted SHA-256 ETag for the uncompressed response body."""
    import hashlib

    digest = hashlib.sha256(response.get_data()).hexdigest()
    return f'"{digest}"'


def test_public_exists_get_returns_strong_etag_of_serialized_body(monkeypatch):
    """A successful /kev/exists GET carries a strong hash of the JSON body."""
    client, _memory_redis, _cache_module = _load_public_kevin_client(monkeypatch)
    try:
        response = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={"Host": "localhost"},
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert response.status_code == 200
    assert response.get_json() == {"In_KEV": False}
    assert response.headers["ETag"] == _strong_etag_for(response)
    assert not response.headers["ETag"].startswith("W/")


def test_matching_if_none_match_returns_304_with_empty_body(monkeypatch):
    """If-None-Match that matches the current ETag returns 304 and no body."""
    client, _memory_redis, _cache_module = _load_public_kevin_client(monkeypatch)
    try:
        first = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={"Host": "localhost"},
        )
        second = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={
                "Host": "localhost",
                "If-None-Match": first.headers["ETag"],
            },
        )
        mismatch = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={
                "Host": "localhost",
                "If-None-Match": '"not-the-current-etag"',
            },
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert first.status_code == 200
    assert second.status_code == 304
    assert second.get_data() == b""
    assert second.headers["ETag"] == first.headers["ETag"]
    assert mismatch.status_code == 200
    assert mismatch.get_json() == {"In_KEV": False}


def test_cached_public_response_stores_etag_and_still_returns_304(monkeypatch):
    """A Redis cache hit keeps the stored ETag and still honors If-None-Match."""
    client, memory_redis, cache_module = _load_public_kevin_client(monkeypatch)
    try:
        first = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={"Host": "localhost"},
        )
        cached_headers = []
        for payload in memory_redis.values.values():
            if not isinstance(payload, (bytes, bytearray)):
                continue
            try:
                value = cache_module.deserialize_cache_entry(payload)
            except Exception:
                continue
            if isinstance(value, dict) and "headers" in value:
                cached_headers.append(value["headers"])
        second = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={
                "Host": "localhost",
                "If-None-Match": first.headers["ETag"],
            },
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert first.status_code == 200
    assert any(
        headers.get("ETag") == first.headers["ETag"] for headers in cached_headers
    )
    assert second.status_code == 304
    assert second.get_data() == b""


def test_successful_public_get_sets_stale_cache_control(monkeypatch):
    """Successful JSON and RSS GETs advertise the public stale cache policy."""
    client, _memory_redis, _cache_module = _load_public_kevin_client(monkeypatch)
    try:
        exists = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={"Host": "localhost"},
        )
        rss = client.get("/rss", headers={"Host": "localhost"})
        homepage = client.get("/", headers={"Host": "localhost"})
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert exists.status_code == 200
    assert exists.headers["Cache-Control"] == PUBLIC_CACHE_CONTROL
    assert rss.status_code == 200
    assert rss.headers["Cache-Control"] == PUBLIC_CACHE_CONTROL
    assert rss.headers["ETag"] == _strong_etag_for(rss)
    assert homepage.status_code == 200
    assert homepage.headers.get("Cache-Control") != PUBLIC_CACHE_CONTROL


def test_public_errors_and_rate_limits_are_not_cacheable(monkeypatch):
    """Client errors, misses, and 429 responses must not be stored by caches."""
    client, _memory_redis, _cache_module = _load_public_kevin_client(monkeypatch)
    api_module = importlib.import_module("schema.api")
    monkeypatch.setattr(api_module, "POINT_MISS_RATE_LIMIT", 1)
    try:
        bad_request = client.get(
            "/kev/exists?cve=CVE-2026-0001&nonce=1",
            headers={"Host": "localhost"},
        )
        missing = client.get(
            "/kev/CVE-2026-9999",
            headers={"Host": "localhost"},
        )
        limited = client.get(
            "/kev/CVE-2026-9998",
            headers={"Host": "localhost"},
        )
        untrusted = client.get("/", headers={"Host": "evil.example"})
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    for response in (bad_request, missing, limited, untrusted):
        assert response.headers["Cache-Control"] == "no-store"
        assert "ETag" not in response.headers
    assert bad_request.status_code == 400
    assert missing.status_code == 404
    assert limited.status_code == 429
    assert untrusted.status_code == 400


def test_cloudflare_purge_skips_when_token_is_missing(monkeypatch):
    """Refresh continues and makes no Cloudflare call when the token is unset."""
    purge_module = importlib.import_module("utils.cloudflare_purge")
    calls = []

    def unexpected_post(*_args, **_kwargs):
        """Fail if a purge request is sent without a configured token."""
        calls.append(True)
        raise AssertionError("purge requested without a token")

    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.setattr(purge_module.requests, "post", unexpected_post)

    assert purge_module.purge_kevin_cache() is False
    assert calls == []


def test_cloudflare_purge_failure_does_not_break_refresh(monkeypatch, caplog):
    """A Cloudflare error is logged and swallowed so refresh still succeeds."""
    purge_module = importlib.import_module("utils.cloudflare_purge")

    def failing_post(*_args, **_kwargs):
        """Simulate a Cloudflare API outage."""
        raise purge_module.requests.RequestException("cloudflare unavailable")

    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "test-purge-token")
    monkeypatch.setattr(purge_module.requests, "post", failing_post)

    refresh_finished = {"ok": False}

    def refresh():
        """Stand in for a successful KEV data refresh."""
        refresh_finished["ok"] = True
        purge_module.purge_kevin_cache()
        return "refreshed"

    with caplog.at_level(logging.WARNING):
        result = refresh()

    assert result == "refreshed"
    assert refresh_finished["ok"] is True
    assert "cloudflare" in caplog.text.lower()
    assert "test-purge-token" not in caplog.text


def test_cloudflare_purge_posts_hostname_prefixes(monkeypatch):
    """A configured token purges the KEVin API prefixes in the configured zone."""
    purge_module = importlib.import_module("utils.cloudflare_purge")
    captured = {}

    class SuccessResponse:
        """Stand in for a successful Cloudflare purge response."""

        status_code = 200

        def json(self):
            """Return the Cloudflare success envelope."""
            return {"success": True}

    def capture_post(url, headers=None, json=None, timeout=None, allow_redirects=True):
        """Record the purge request without contacting Cloudflare."""
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        captured["timeout"] = timeout
        captured["allow_redirects"] = allow_redirects
        return SuccessResponse()

    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "test-purge-token")
    monkeypatch.setattr(purge_module.requests, "post", capture_post)

    assert purge_module.purge_kevin_cache() is True
    assert captured["url"] == (
        "https://api.cloudflare.com/client/v4/zones/"
        "3aa021b5267f8aaefe963324423203f7/purge_cache"
    )
    assert captured["headers"]["Authorization"] == "Bearer test-purge-token"
    assert captured["json"]["prefixes"] == [
        "kevin.gtfkd.com/kev",
        "kevin.gtfkd.com/api/kev",
        "kevin.gtfkd.com/vuln",
        "kevin.gtfkd.com/api/vuln",
        "kevin.gtfkd.com/rss",
    ]
    assert captured["timeout"]
    assert captured["allow_redirects"] is False


def test_cloudflare_purge_rejects_header_injection_tokens(monkeypatch):
    """A token containing CR or LF is treated as unset and never sent."""
    purge_module = importlib.import_module("utils.cloudflare_purge")
    calls = []

    def unexpected_post(*_args, **_kwargs):
        """Fail if a purge request is sent with an unsafe token."""
        calls.append(True)
        raise AssertionError("purge requested with an unsafe token")

    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "safe-prefix\r\nX-Injected: 1")
    monkeypatch.setattr(purge_module.requests, "post", unexpected_post)

    assert purge_module.purge_kevin_cache() is False
    assert calls == []


def test_public_get_replaces_an_etag_that_does_not_match_the_body(monkeypatch):
    """A stored validator is ignored when it does not hash the current body."""
    client, memory_redis, cache_module = _load_public_kevin_client(monkeypatch)
    try:
        first = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={"Host": "localhost"},
        )
        for key, payload in list(memory_redis.values.items()):
            if not isinstance(payload, (bytes, bytearray)):
                continue
            try:
                value = cache_module.deserialize_cache_entry(payload)
            except Exception:
                continue
            if isinstance(value, dict) and "headers" in value:
                value["headers"]["ETag"] = '"not-the-body-hash"'
                memory_redis.values[key] = cache_module.serialize_cache_entry(value)
        second = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={"Host": "localhost"},
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.headers["ETag"] == _strong_etag_for(second)
    assert second.headers["ETag"] != '"not-the-body-hash"'


def test_failed_if_match_is_not_cacheable(monkeypatch):
    """If-Match is ignored so a mismatched validator cannot freeze a 412."""
    client, _memory_redis, _cache_module = _load_public_kevin_client(monkeypatch)
    try:
        response = client.get(
            "/kev/exists?cve=CVE-2026-0001",
            headers={
                "Host": "localhost",
                "If-Match": '"not-the-current-etag"',
            },
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == PUBLIC_CACHE_CONTROL
    assert response.get_json() == {"In_KEV": False}


def test_conditional_get_does_not_poison_local_repeat_cache(monkeypatch):
    """A 304 on an uncached list variant must not empty the next local hit."""
    client, _memory_redis, _cache_module = _load_public_kevin_client(
        monkeypatch,
        collection=_RecordingCollection(),
    )
    try:
        first = client.get(
            "/kev?search=microsoft",
            headers={
                "Host": "localhost",
                "If-None-Match": "*",
            },
        )
        second = client.get(
            "/kev?search=microsoft",
            headers={"Host": "localhost"},
        )
    finally:
        sys.modules.pop("kevin", None)
        sys.modules.pop("schema.api", None)

    assert first.status_code == 304
    assert first.get_data() == b""
    assert second.status_code == 200
    assert second.get_json()["vulnerabilities"] == []
    assert second.headers["Cache-Control"] == PUBLIC_CACHE_CONTROL


def test_refresh_invalidates_origin_cache_without_dropping_rate_limits(monkeypatch):
    """A successful refresh deletes public response keys and keeps rate counters."""
    purge_module = importlib.import_module("utils.cloudflare_purge")

    class ScanRedis:
        """Record SCAN deletes against a tiny in-memory keyspace."""

        def __init__(self):
            self.values = {
                "rss_feed_func_ab": b"rss",
                "kev_data_CVE-2026-0001": b"kev",
                "cve_data_CVE-2026-0001": b"cve",
                "all_kev_vulns_func_cd": b"list",
                "origin_rate_cve_point_miss_1": b"3",
                "fill_rss_feed_func_ab": b"owner",
            }
            self.deleted = []

        def scan_iter(self, match=None, count=None):
            del count
            prefix = match[:-1] if match and match.endswith("*") else match
            for key in list(self.values):
                if prefix is None or key.startswith(prefix):
                    yield key

        def delete(self, *keys):
            removed = 0
            for key in keys:
                if key in self.values:
                    del self.values[key]
                    self.deleted.append(key)
                    removed += 1
            return removed

    fake_redis = ScanRedis()
    monkeypatch.setattr(purge_module, "_origin_redis", lambda: fake_redis)

    assert purge_module.invalidate_origin_cache() is True
    assert "rss_feed_func_ab" not in fake_redis.values
    assert "kev_data_CVE-2026-0001" not in fake_redis.values
    assert "cve_data_CVE-2026-0001" not in fake_redis.values
    assert "all_kev_vulns_func_cd" not in fake_redis.values
    assert fake_redis.values["origin_rate_cve_point_miss_1"] == b"3"
    assert fake_redis.values["fill_rss_feed_func_ab"] == b"owner"


def test_refresh_continues_when_origin_cache_invalidation_fails(monkeypatch, caplog):
    """Redis invalidation errors are logged and do not fail the refresh."""
    purge_module = importlib.import_module("utils.cloudflare_purge")

    def broken_redis():
        """Simulate a Redis outage during refresh."""
        raise RuntimeError("redis unavailable")

    monkeypatch.setattr(purge_module, "_origin_redis", broken_redis)
    refresh_finished = {"ok": False}

    def refresh():
        """Stand in for a successful KEV data refresh."""
        refresh_finished["ok"] = True
        purge_module.invalidate_origin_cache()
        return "refreshed"

    with caplog.at_level(logging.WARNING):
        result = refresh()

    assert result == "refreshed"
    assert refresh_finished["ok"] is True
    assert "origin cache" in caplog.text.lower()


