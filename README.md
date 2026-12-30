# KEVin

The missing API for CISA's Known Exploited Vulnerabilities Catalog ([here](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)).

## Public Host

Accessing KEVin can be done so at https://kevin.gtfkd.com/

Rate limits are currently in place. The Cloudflare edge cache is 30 minutes
for `/kev` and `/api`, and browsers cache those responses for 5 minutes.
Successful public JSON and RSS GETs also send a strong ETag and
`Cache-Control: public, max-age=300, stale-while-revalidate=60, stale-if-error=600`.
A matching `If-None-Match` request returns 304 with no body. After a
successful KEV or NVD refresh, KEVin drops the matching Redis entries and
purges the cached `/kev`, `/api/kev`, `/vuln`, `/api/vuln`, and `/rss`
prefixes for `kevin.gtfkd.com`.

### Status

To check the status of the hosted instance, please refer to our statuspage: https://kevinapi.statuspage.io/

## Features

- Fetch vulnerability details by CVE ID
- Retrieve a list of all vulnerabilities
- Get new vulnerabilities added in the last X days

## Setup

- `python3 -m venv env`
- `source env/bin/activate`
- `pip3 install -r requirements.txt`

### Add .env

Add necessary API KEYS. 

- API_KEY = nvd api key -- [Obtained here](https://nvd.nist.gov/developers/request-an-api-key)

```
API_KEY=xxx
MONGODB_URI_PROD=mongodb://MONGO_PROD_IP:27017/
MONGODB_URI_DEV=mongodb://localhost:27017/
PUBLIC_BASE_URL=https://kevin.gtfkd.com
TRUSTED_HOSTS=kevin.gtfkd.com,localhost,127.0.0.1
ORIGIN_RATE_LIMIT_WINDOW_SECONDS=1
UNCACHED_QUERY_RATE_LIMIT=10
POINT_MISS_RATE_LIMIT=20
NEGATIVE_CACHE_TIMEOUT=15
NEGATIVE_CACHE_MAX_ENTRIES=1024
CACHE_SINGLEFLIGHT_WAIT_SECONDS=0
CACHE_FILL_LOCK_SECONDS=15
FILL_LOCK_MAX_INFLIGHT=1024
MAX_PAGE=100
MAX_SKIP=2500
CACHE_TTL_JITTER_RATIO=0.1
CLOUDFLARE_API_TOKEN=
```

Feel free to edit the mongodb in use or variable names. I have both in here since I work on prod and dev mongodbs for the hosted version of KEVin at kevin.gtfkd.com/*.

`CLOUDFLARE_API_TOKEN` is optional. When it is set, a successful data
refresh purges the KEVin hostname prefixes in zone
`3aa021b5267f8aaefe963324423203f7`. Create the token with Zone Cache Purge
permission on that zone only. Leave it empty to skip the purge. Never
commit the token.

`PUBLIC_BASE_URL` is the canonical public origin used in homepage metadata.
`TRUSTED_HOSTS` is a comma-separated allowlist for accepted HTTP Host headers;
include the hostname used by local health checks and reverse proxies.

The origin-admission settings are read once at startup. Redis enforces the
shared per-window limits across workers: `UNCACHED_QUERY_RATE_LIMIT` covers
list and recent-KEV cache misses, and `POINT_MISS_RATE_LIMIT` covers point,
RSS, and metrics misses. A request that exceeds the budget is rejected
before a per-key fill lock is created. `FILL_LOCK_MAX_INFLIGHT` (default
1024) caps how many distinct fills can be open at once. Cached 2xx and 4xx
responses share the same TTL.
Fill locks (`CACHE_FILL_LOCK_SECONDS`, default 15) serialize origin work
across workers with owner tokens. Keep this above `GREENLET_TIMEOUT`
(default 10). Shortening it toward MongoDB's 5 second query deadline lets a
second worker start a fill while the first is still running.
`CACHE_SINGLEFLIGHT_WAIT_SECONDS` defaults to 0 so a contended key fails
immediately, and `CACHE_TTL_JITTER_RATIO` spreads expiry with
`secrets.randbelow`.
High-cardinality `/kev` search and actor variants stay out of Redis; exact
repeats use a bounded in-process cache.
Manual point resources also keep at most `NEGATIVE_CACHE_MAX_ENTRIES`
short-lived local misses as an L1 cache in front of Redis. A repeat miss is
answered from that local entry and does not read Redis again until it expires.
`/kev` list pages are capped by `MAX_PAGE` (default 100) and `MAX_SKIP`
(default 2500) so deep pagination cannot walk a large index range.
`search` and `actor` are case-insensitive prefixes of `vendorProject` and
threat-actor names. They are not unanchored substring scans. `order` must be
`asc` or `desc`.

**Set up MongoDB:**

- Install MongoDB: [MongoDB Installation Guide](https://www.mongodb.com/docs/manual/installation/)
- Start MongoDB server
- Configure MongoDB details in kevin.py:

**Run update.py**

`update.py` will pull data from CISA and populate your mongodb. Enjoy.

## Deploying to docker

Below is an example docker-compose.yml file for deploying the web half of KEVin.

**make sure your .env file has the correct values!!!**

```
version: '3'
services:
  flask_app:
    build:
      context: .  # The build context is now the KEVin folder
      dockerfile: Dockerfile  # Use the Dockerfile we created inside KEVin
    container_name: KEVin
    env_file:
      - .env
    networks:
      - gtfkdProd
    ports:
      - "8444:8444"  # Map host port to container port
    restart: unless-stopped
networks:
  gtfkdProd:
    external: true
```

## Usage

- Fetch KEV entries by CVE: `/kev/CVE-2023-1234`
- Retrieve all KEV entries: `/kev`
- Get new vulns added in the last X days: `/kev/new/7`
- Pull CISA, MITRE, NVD data for a CVE: `/vuln/<string:cve_id>`
- Pull just NVD data for a CVE: `/vuln/<string:cve_id>/nvd`
- Prefix-search KEV vendors `/kev?search=Microsoft`

## Considerations

**You should not expose mongodb to the broader internet.**

## Contributing

Contributions are welcome! If you find any issues or have ideas for improvements, please feel free to open an issue or submit a pull request. I won't have a whole lot of time to improve this at the moment
