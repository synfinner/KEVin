#!/usr/bin/env python3

from gevent import monkey
monkey.patch_all()


# Standard Library Imports
import logging
import os
from datetime import datetime, timezone
from decimal import Decimal

# Third-Party Library Imports
from bson.int64 import Int64
from dotenv import load_dotenv
import msgspec
from flask.json.provider import JSONProvider
from flask import Flask, jsonify, render_template, request, Response, send_from_directory
from flask_restful import Api
from flask_compress import Compress
from flask_cors import CORS
from pymongo.errors import PyMongoError

# Project-Specific Imports
from utils.database import collection, all_vulns_collection
from utils.backend_capacity import (
    BackendBusyError,
    BackendTimeoutError,
    note_query_timeout,
    run_backend_tasks,
)
from utils.cache_manager import (
    POINT_MISS_RATE_BUCKET,
    POINT_MISS_RATE_LIMIT,
    kev_cache as cache,
)
from utils.http_cache import apply_http_cache_headers
from utils.sanitizer import (
    canonical_cve_arguments,
    normalize_cve_id,
    sanitize_query,
)
from utils.rss_feed import create_rss_feed
from modules.reportgen import report_gen
from schema.api import (
    cveLandResource,
    cveNVDResource,
    cveMitreResource,
    VulnerabilityResource,
    AllKevVulnerabilitiesResource,
    RecentKevVulnerabilitiesResource,
    RecentVulnerabilitiesByDaysResource
)
from schema.serializers import serialize_vulnerability, serialize_all_vulnerability


logging.basicConfig(level=logging.ERROR)
logger = logging.getLogger(__name__)

# Timeout (seconds) for greenlet joins to avoid request hangs
GREENLET_TIMEOUT = int(os.environ.get("GREENLET_TIMEOUT", "10"))
MONGO_QUERY_MAX_TIME_MS = max(100, int(os.environ.get("MONGO_QUERY_MAX_TIME_MS", "5000")))

# Load environment variables using python-dotenv
load_dotenv()

PUBLIC_BASE_URL = os.environ.get(
    "PUBLIC_BASE_URL",
    "https://kevin.gtfkd.com",
).rstrip("/")
TRUSTED_HOSTS = {
    host.strip().lower()
    for host in os.environ.get(
        "TRUSTED_HOSTS",
        "kevin.gtfkd.com,localhost,127.0.0.1",
    ).split(",")
    if host.strip()
}


def _normalize_datetimes(obj):
    """Return obj with naive and UTC datetimes rendered with a "+00:00" suffix.

    msgspec encodes datetime values natively and never passes them to
    enc_hook, so naive datetimes (assumed UTC) and UTC-aware datetimes are
    converted to ISO 8601 strings ending in "+00:00" before encoding. This
    preserves the response format clients already receive. Other offsets keep
    msgspec's native ISO 8601 output.
    """
    if isinstance(obj, datetime):
        if obj.tzinfo is None:
            return obj.isoformat() + "+00:00"
        if obj.utcoffset() == timezone.utc.utcoffset(None):
            return obj.replace(tzinfo=None).isoformat() + "+00:00"
        return obj
    if isinstance(obj, dict):
        return {_normalize_datetimes(k) if isinstance(k, datetime) else k: _normalize_datetimes(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_datetimes(item) for item in obj]
    return obj


def _msgspec_enc_hook(obj):
    """Convert types that msgspec does not encode natively."""
    if isinstance(obj, Int64):
        return int(obj)
    if isinstance(obj, Decimal):
        return str(obj)
    if hasattr(obj, "__html__"):
        return str(obj.__html__())
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


class MsgspecProvider(JSONProvider):
    """Flask JSON provider backed by msgspec.

    Naive and UTC datetimes are serialized with a "+00:00" suffix, and
    Decimal, Markup, and BSON Int64 values are converted by _msgspec_enc_hook.
    """

    def dumps(self, obj, **kwargs):
        """Serialize obj to a JSON string."""
        return msgspec.json.encode(
            _normalize_datetimes(obj),
            enc_hook=_msgspec_enc_hook,
        ).decode("utf-8")

    def loads(self, s, **kwargs):
        """Deserialize JSON text or UTF-8 bytes."""
        return msgspec.json.decode(s)


# Initialize the Flask app and the Flask-RESTful API
app = Flask(__name__)
# Use msgspec for JSON serialization of API responses.
app.json_provider_class = MsgspecProvider
app.json = app.json_provider_class(app)
api = Api(app)

# Enable GZIP compression for all routes
compress = Compress(app)

# Enable CORS for all routes
CORS(app)


@app.before_request
def reject_untrusted_host():
    """Reject request authorities outside the deployment's host allowlist."""
    hostname = request.host.partition(":")[0].lower()
    if hostname not in TRUSTED_HOSTS:
        return jsonify({"error": "Untrusted Host header"}), 400
    return None


@app.after_request
def add_browser_security_headers(response):
    """Constrain browser content sources and common MIME-sniffing behavior."""
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://code.jquery.com "
        "https://cdn.jsdelivr.net https://maxcdn.bootstrapcdn.com "
        "https://cdn.datatables.net; "
        "style-src 'self' 'unsafe-inline' https://maxcdn.bootstrapcdn.com "
        "https://cdn.datatables.net https://cdnjs.cloudflare.com "
        "https://fonts.googleapis.com; "
        "font-src 'self' data: https://fonts.gstatic.com "
        "https://cdnjs.cloudflare.com; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


@app.after_request
def add_http_cache_headers(response):
    """Apply public ETags, conditional GETs, and Cache-Control policy."""
    return apply_http_cache_headers(response)


# Route for the root endpoint ("/")
@app.route("/")
@cache(timeout=1800) # 30 minute cache for the main route.
def index():
    """
    Serve the main page.

    This function renders the 'index.html' template and returns the
    rendered HTML content. The response is cached for 30 minutes to
    reduce server load.
    """
    return render_template("index.html", public_base_url=PUBLIC_BASE_URL)

@app.route('/robots.txt')
# 1 hour cache.
@cache(timeout=3600)
def serve_robots_txt():
    """
    Serve the 'robots.txt' file for web crawlers.

    This function reads the 'robots.txt' file from the static folder,
    creates an HTTP response with the file's content, and sets the
    appropriate 'Content-Type' header for plain text. The response
    is cached for 1 hour to reduce server load.
    """
    return send_from_directory(app.static_folder, 'robots.txt', mimetype='text/plain')

@app.route('/graph')
def serve_graph_html():
    """
    Serve the graph visualization HTML page.

    This function reads the 'cve_visualization.html' file from the static folder,
    creates an HTTP response with the file's content, and sets the appropriate
    'Content-Type' header for plain text. The response is not cached to ensure
    that the latest data is always served.
    """
    return send_from_directory(app.static_folder, 'cve_visualization.html', mimetype='text/html')

@app.route('/viz')
def serve_viz_html():
    """
    Serve the visualization HTML page.

    This function reads the 'viz.html' file from the static folder,
    creates an HTTP response with the file's content, and sets the
    appropriate 'Content-Type' header for plain text. The response is
    not cached to ensure that the latest data is always served.
    """
    return send_from_directory(app.static_folder, 'viz.html', mimetype='text/html')

@app.route('/privacy-policy')
# 1 hour cache.
@cache(timeout=3600)
def serve_privacy_policy():
    """
    Serve the privacy policy HTML page.

    This function reads the 'privacy.html' file from the static folder,
    creates an HTTP response with the file's content, and sets the
    appropriate 'Content-Type' header for plain text. The response is
    cached for 1 hour to reduce server load.
    """
    return send_from_directory(app.static_folder, 'privacy.html', mimetype='text/html')

@app.route('/about')
# 2 hour cache.
@cache(timeout=7200)
def serve_about_page():
    """
    Serve the about page.

    This function reads the 'about.html' file from the static folder,
    creates an HTTP response with the file's content, and sets the
    appropriate 'Content-Type' header for plain text. The response is
    cached for 2 hours to reduce server load.
    """
    return send_from_directory(app.static_folder, 'about.html', mimetype='text/html')

@app.route('/donate')
# 2 hour cache.
@cache(timeout=7200)
def serve_donate():
    """
    Serve the donate page.

    This function reads the 'donate.html' file from the static folder,
    creates an HTTP response with the file's content, and sets the
    appropriate 'Content-Type' header for plain text. The response is
    cached for 2 hours to reduce server load.
    """
    return send_from_directory(app.static_folder, 'donate.html', mimetype='text/html')

# Route for example page ("/example")
@app.route("/examples")
@cache(timeout=3600) # 1 hour cache for the example page.
def example():
    """
    Serve the example page.

    This function renders the 'example.html' template and returns the
    rendered HTML content. The response is cached for 1 hour to reduce
    server load.
    """
    return render_template("example.html")

@app.route("/agreement")
@cache(timeout=7200)  # 2 hour cache for the agreement page.
def user_agreement():
    """
    Serve the user agreement page.

    This function reads the 'agreement.html' file from the static folder,
    creates an HTTP response with the file's content, and sets the
    appropriate 'Content-Type' header for plain text. The response is
    cached for 2 hours to reduce server load.
    """
    return send_from_directory(app.static_folder, 'agreement.html', mimetype='text/html')

@app.route("/rss")
@cache(
    timeout=1800,
    key_prefix='rss_feed',
    miss_rate_limit=POINT_MISS_RATE_LIMIT,
    rate_limit_bucket=POINT_MISS_RATE_BUCKET,
)  # 30 minute cache for the RSS feed.
def rss_feed():
    """
    Serve the RSS feed.

    This function fetches the 12 most recent KEV entries from the MongoDB
    collection, creates an RSS feed from the entries, and returns the RSS
    feed as a response. The response is cached for 30 minutes to reduce
    server load.
    """
    def fetch_recent_entries():
        cursor = (
            collection.find()
            .sort("dateAdded", -1)
            .limit(12)
            .max_time_ms(MONGO_QUERY_MAX_TIME_MS)
        )
        return list(cursor)

    try:
        recent_entries = run_backend_tasks(
            [fetch_recent_entries],
            timeout=GREENLET_TIMEOUT,
        )[0]
    except BackendBusyError:
        return jsonify({"error": "Backend busy"}), 503
    except BackendTimeoutError:
        return jsonify({"error": "Backend timeout"}), 504
    except PyMongoError as exc:
        note_query_timeout(exc)
        return jsonify({"error": "Backend unavailable"}), 503

    # Create an RSS feed from the recent KEV Entries
    rss_feed = create_rss_feed(recent_entries)
    return Response(rss_feed, mimetype='application/rss+xml')


# Route for the metrics page ("/get_metrics")
@app.route('/get_metrics')
@cache(
    timeout=1800,
    miss_rate_limit=POINT_MISS_RATE_LIMIT,
    rate_limit_bucket=POINT_MISS_RATE_BUCKET,
) # 30 minute cache for the metrics route.
def get_metrics():
    """
    Retrieve metrics for the KEV and CVE databases.

    This function counts the number of KEVs and CVEs in their respective
    collections using Gevent for concurrent execution. It returns the
    counts as a JSON response.

    Returns:
        Response: A JSON object containing the counts of CVEs and KEVs.
    """
    # Use Gevent to spawn greenlets for counting documents
    def count_kevs():
        return collection.estimated_document_count()

    def count_cves():
        return all_vulns_collection.estimated_document_count()

    try:
        kevs_count, cves_count = run_backend_tasks(
            [count_kevs, count_cves],
            timeout=GREENLET_TIMEOUT,
        )
    except BackendBusyError:
        return jsonify({"error": "Backend busy"}), 503
    except BackendTimeoutError:
        return jsonify({"error": "Backend timeout"}), 504
    except PyMongoError as exc:
        note_query_timeout(exc)
        return jsonify({"error": "Backend unavailable"}), 503

    # Create a dictionary to hold the metrics
    metrics = {
        'cves_count': cves_count, # Number of CVEs
        'kevs_count': kevs_count, # Number of KEVs
    }
    # Return the metrics as a JSON response
    return jsonify(metrics)

def parse_cve_query():
    """Return one validated CVE query and reject duplicates or extra fields."""
    if set(request.args.keys()) != {"cve"}:
        raise ValueError("Exactly one CVE query parameter is required")
    cve_values = request.args.getlist("cve")
    if len(cve_values) != 1:
        raise ValueError("Duplicate CVE query parameters are not allowed")
    return normalize_cve_id(cve_values[0])


def canonical_cve_query_items():
    """Return validated CVE query items for stable public cache identity."""
    return [("cve", [parse_cve_query()])]


def lookup_one(database_collection, query):
    """Run one MongoDB point lookup through shared backend admission."""
    return run_backend_tasks(
        [lambda: database_collection.find_one(query)],
        timeout=GREENLET_TIMEOUT,
    )[0]


# Route to check if a specific CVE ID exists in the KEV database collection
# Example usage: /kev/exists?cve=CVE-2021-1234
@app.route("/kev/exists", methods=["GET"])
@cache(
    timeout=15,
    key_prefix="cve_exist",
    query_string=canonical_cve_query_items,
    include_path=False,
    miss_rate_limit=POINT_MISS_RATE_LIMIT,
    rate_limit_bucket=POINT_MISS_RATE_BUCKET,
)
def cve_exist():
    """
    Check if a specific CVE ID exists in the KEV database.

    This function extracts the 'cve' query parameter from the request URL,
    sanitizes it to prevent SQL injection attacks, and checks the database
    for the existence of the corresponding vulnerability. It returns a JSON
    response indicating whether the CVE ID exists in the KEV database.

    Query Parameters:
    - cve (str): The CVE ID to check for existence in the KEV database.

    Returns:
    Response: A JSON response indicating whether the CVE ID exists in the
              KEV database. Returns a 400 error if the CVE ID is not provided.
    """
    sanitized_cve_id = parse_cve_query()

    try:
        vulnerability = lookup_one(collection, {"cveID": sanitized_cve_id})
    except BackendBusyError:
        return jsonify({"error": "Backend busy"}), 503
    except BackendTimeoutError:
        return jsonify({"error": "Backend timeout"}), 504
    except PyMongoError as exc:
        note_query_timeout(exc)
        return jsonify({"error": "Backend unavailable"}), 503

    # If the vulnerability is found, return a JSON response indicating that the CVE ID exists in the KEV database
    if vulnerability:
        return jsonify({"In_KEV": True})
    # If the vulnerability is not found, return a JSON response indicating that the CVE ID does not exist in the KEV database
    else:
        return jsonify({"In_KEV": False})

# Route for generating a report for a specific vulnerability
@app.route("/vuln/<string:cve_id>/report", methods=["GET"])
@cache(
    key_prefix="vulnerability_report",
    canonical_args=canonical_cve_arguments,
    include_path=False,
    miss_rate_limit=POINT_MISS_RATE_LIMIT,
    rate_limit_bucket=POINT_MISS_RATE_BUCKET,
)
def vulnerability_report(cve_id):
    """
    Generate a report for a specific vulnerability identified by its CVE ID.

    This function sanitizes the input CVE ID to prevent SQL injection attacks,
    retrieves the corresponding vulnerability from the database, and generates
    a report using the reportgen library. If the vulnerability is found, it
    renders the vulnerability report template with the generated report. If
    the vulnerability is not found, it returns a 404 error message.

    Parameters:
    - cve_id (str): The CVE ID of the vulnerability for which the report is generated.

    Returns:
    Response: Renders the vulnerability report template if the vulnerability is found,
              or returns a 404 error message if the vulnerability is not found.
    """
    sanitized_cve_id = normalize_cve_id(cve_id)
    try:
        vulnerability = lookup_one(
            all_vulns_collection,
            {"_id": sanitized_cve_id},
        )
    except BackendBusyError:
        return jsonify({"error": "Backend busy"}), 503
    except BackendTimeoutError:
        return jsonify({"error": "Backend timeout"}), 504
    except PyMongoError as exc:
        note_query_timeout(exc)
        return jsonify({"error": "Backend unavailable"}), 503
    # If the vulnerability is found
    if vulnerability:
        # Send the vulnerability data to the reportgen library to generate the report
        report = report_gen(vulnerability)
        # Render the vulnerability report template with the generated report
        return render_template("vulnerability_report.html", report=report)
    # If the vulnerability is not found, return an error message
    else:
        return {"message": "Vulnerability not found"}, 404

# Define error handler for 500s
@app.errorhandler(500)
def internal_server_error(e):
    """
    Handle internal server errors.

    This function returns a JSON response with an error message and a 500 status
    code. The response is not cached.
    """
    return jsonify({"error": "Internal server error! Synfinner probably broke something."}), 500

# Define error handler for 404s
@app.errorhandler(404)
def not_found(e):
    """
    Handle 404 errors.

    This function returns a JSON response with an error message and a 404 status
    code. The response is not cached.
    """
    return jsonify({"error": "You found nothing! Congratulations!"}), 404

# OpenAI route for a specific vulnerability with cve parameter
@app.route("/openai/kev")
@cache(
    timeout=10,
    key_prefix="openai_kev",
    query_string=canonical_cve_query_items,
    include_path=False,
    miss_rate_limit=POINT_MISS_RATE_LIMIT,
    rate_limit_bucket=POINT_MISS_RATE_BUCKET,
)
def openai_kev():
    """
    Retrieve KEV vulnerability data for a specific CVE ID from the database.

    This function extracts the 'cve' query parameter from the request URL,
    sanitizes it to prevent SQL injection attacks, and fetches the corresponding
    vulnerability from the database. If the vulnerability is found, it serializes
    the data and returns it as a JSON response. If the CVE ID is not provided
    or the vulnerability is not found, it returns an appropriate error message.

    Query Parameters:
    - cve (str): The CVE ID of the vulnerability to retrieve.

    Returns:
    Response: A JSON response containing the serialized KEV vulnerability data
              or an error message if the CVE ID is missing or the vulnerability
              is not found.
    """
    sanitized_cve_id = parse_cve_query()
    try:
        vulnerability = lookup_one(collection, {"cveID": sanitized_cve_id})
    except BackendBusyError:
        return {"error": "Backend busy"}, 503
    except BackendTimeoutError:
        return {"error": "Backend timeout"}, 504
    except PyMongoError as exc:
        note_query_timeout(exc)
        return {"error": "Backend unavailable"}, 503
    # If the vulnerability is found, serialize it and return it as a JSON response
    if vulnerability:
        data = serialize_vulnerability(vulnerability)
        response = jsonify(data)
        # Set the content type of the response to 'application/json'
        response.content_type = "application/json"
        return response
    # If the vulnerability is not found, return an error message
    else:
        return {"message": "Vulnerability not found"}, 404
    
# OpenAI route for all vulnerabilities with cve parameter
@app.route("/openai/vuln")
@cache(
    timeout=10,
    key_prefix="openai_vuln",
    query_string=canonical_cve_query_items,
    include_path=False,
    miss_rate_limit=POINT_MISS_RATE_LIMIT,
    rate_limit_bucket=POINT_MISS_RATE_BUCKET,
)
def openai_vuln():
    """
    Retrieve vulnerability data for a specific CVE ID from the database.

    This function extracts the 'cve' query parameter from the request URL,
    sanitizes it to prevent SQL injection attacks, and fetches the corresponding
    vulnerability from the database. If the vulnerability is found, it serializes
    the data and returns it as a JSON response. If the CVE ID is not provided
    or the vulnerability is not found, it returns an appropriate error message.

    Query Parameters:
    - cve (str): The CVE ID of the vulnerability to retrieve.

    Returns:
    Response: A JSON response containing the serialized vulnerability data
              or an error message if the CVE ID is missing or the vulnerability
              is not found.
    """
    sanitized_cve_id = parse_cve_query()
    try:
        vulnerability = lookup_one(
            all_vulns_collection,
            {"_id": sanitized_cve_id},
        )
    except BackendBusyError:
        return {"error": "Backend busy"}, 503
    except BackendTimeoutError:
        return {"error": "Backend timeout"}, 504
    except PyMongoError as exc:
        note_query_timeout(exc)
        return {"error": "Backend unavailable"}, 503
    # If the vulnerability is found, serialize it and return it as a JSON response
    if vulnerability:
        data = serialize_all_vulnerability(vulnerability)
        response = jsonify(data)
        # Set the content type of the response to 'application/json'
        response.content_type = "application/json"
        return response
    # If the vulnerability is not found, return an error message
    else:
        return {"message": "Vulnerability not found"}, 404

# Define the resource routes for the KEVin API.
# Each tuple contains a resource class and its corresponding URL endpoint.
resources = [
    (VulnerabilityResource, "/kev/<string:cve_id>", "kev_vulnerability_resource"),  # Unique endpoint for /kev
    (VulnerabilityResource, "/api/kev/<string:cve_id>", "api_kev_vulnerability_resource"),  # Unique endpoint for /api/kev
    (AllKevVulnerabilitiesResource, "/kev", "all_kevs_resource"),  # Unique endpoint for /kev
    (AllKevVulnerabilitiesResource, "/api/kev", "api_all_kevs_resource"),  # Unique endpoint for /api/kev
    (RecentKevVulnerabilitiesResource, "/kev/recent", "recent_kevs_resource"),  # Unique endpoint for /kev/recent
    (RecentKevVulnerabilitiesResource, "/api/kev/recent", "api_recent_kevs_resource"),  # Unique endpoint for /api/kev/recent
    (cveLandResource, "/vuln/<string:cve_id>", "cve_land_resource"),  # Unique endpoint for /vuln
    (cveLandResource, "/api/vuln/<string:cve_id>", "api_cve_land_resource"),  # Unique endpoint for /api/vuln
    (cveNVDResource, "/vuln/<string:cve_id>/nvd", "cve_nvd_resource"),  # Unique endpoint for /vuln/nvd
    (cveNVDResource, "/api/vuln/<string:cve_id>/nvd", "api_cve_nvd_resource"),  # Unique endpoint for /api/vuln/nvd
    (cveMitreResource, "/vuln/<string:cve_id>/mitre", "cve_mitre_resource"),  # Unique endpoint for /vuln/mitre
    (cveMitreResource, "/api/vuln/<string:cve_id>/mitre", "api_cve_mitre_resource"),  # Unique endpoint for /api/vuln/mitre
    (RecentVulnerabilitiesByDaysResource, "/vuln/published", {"query_type": "published"}, "recent_published_vulns_resource"),  # Unique endpoint for /vuln/published
    (RecentVulnerabilitiesByDaysResource, "/api/vuln/published", {"query_type": "published"}, "api_recent_published_vulns_resource"),  # Unique endpoint for /api/vuln/published
    (RecentVulnerabilitiesByDaysResource, "/vuln/modified", {"query_type": "modified"}, "recent_modified_vulns_resource"),  # Unique endpoint for /vuln/modified
    (RecentVulnerabilitiesByDaysResource, "/api/vuln/modified", {"query_type": "modified"}, "api_recent_modified_vulns_resource"),  # Unique endpoint for /api/vuln/modified
]

# Add resources to the API with unique endpoints
for resource in resources:
    try:
        if len(resource) == 3:  # Case for resources with just the resource class, URL, and endpoint
            api.add_resource(resource[0], resource[1], strict_slashes=False, endpoint=resource[2])
        elif len(resource) == 4:  # Case for resources with additional kwargs (e.g., query_type)
            api.add_resource(resource[0], resource[1], strict_slashes=False, resource_class_kwargs=resource[2], endpoint=resource[3])
    except ValueError:
        logger.error(f"Error adding resource: {resource}")
# Check if the script is being run directly
if __name__ == "__main__":
    # Start the Flask application using the Gevent WSGI server
    #http_server = WSGIServer(('0.0.0.0', 5000), app)
    # Keep the server running indefinitely to handle incoming requests
    #http_server.serve_forever()
    app.run(debug=False, host='0.0.0.0', port=5000, threaded=False)
