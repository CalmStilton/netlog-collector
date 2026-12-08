# netlog-collector: design

## 1. Purpose

Copy two log sources into VictoriaLogs, as JSON lines, without changing either
source:

1. **AdGuard Home query logs**, from one or more instances.
2. **UniFi Network system log** (`system-log` API), including threat alerts.
3. **UniFi traffic flows** (`traffic-flows` API), optional: every connection the
   gateway saw, allowed or blocked.

Output goes to VictoriaLogs' JSON-lines ingest. Grafana (with the
VictoriaLogs data source) does the searching and graphing; that is out of scope
here.

Non-goals: parsing packet or flow data, running as a syslog server, storing
anything itself beyond a small state file, any write to AdGuard or UniFi.

## 2. How it runs

One process, Python 3.12, one thread per configured source. Each source loop:

1. wait `POLL_INTERVAL` seconds;
2. fetch everything newer than the last position it saved;
3. normalise entries into flat JSON records;
4. send them to VictoriaLogs in batches;
5. **only after VictoriaLogs accepts a batch**, save the new position.

A failed fetch or send leaves the position unchanged, so the next poll retries
the same range. Duplicates are possible after a failure and are removed by the
dedup rule in section 6.

## 3. Sources

### 3.1 AdGuard Home

For each instance listed in `ADGUARD_INSTANCES`:

- `GET {url}/control/querylog?limit=500` with HTTP basic auth, newest first.
  Response: `{"oldest": "<RFC3339>", "data": [ ... ]}`.
- Page backwards with `older_than=<oldest from the previous response>` until an
  entry at or before the saved position is reached, a page is empty, or
  `ADGUARD_MAX_PAGES` (default 20) pages were read.
- Fields used from each entry: `time`, `client`, `client_info.name`,
  `question.name`, `question.type`, `reason`, `status`, `rules[].text`,
  `rules[].filter_list_id`, `upstream`, `elapsedMs`, `cached`, `answer[0].value`.
- `blocked` is true when `reason` is one of `FilteredBlackList`,
  `FilteredSafeBrowsing`, `FilteredParental`, `FilteredInvalid`,
  `FilteredBlockedService`. Rewrites and SafeSearch substitutions are **not**
  blocks.

### 3.2 UniFi Network

- **Login.** `POST {UNIFI_URL}/api/auth/login` with JSON
  `{"username": ..., "password": ..., "remember": false}`. A successful login
  sets a session cookie and returns a CSRF token in the `X-CSRF-Token` header.
  Send that token, and any later `X-Updated-CSRF-Token`, on every `POST`.
  Log in again on a 401 or 403.
- **Fetch.** For each name in `UNIFI_LOGS` (default `all,threat-alert`):
  `POST {UNIFI_URL}/proxy/network/v2/api/site/{UNIFI_SITE}/system-log/{name}`
  with JSON `{"timestampFrom": <ms>, "timestampTo": <ms>, "pageNumber": n,
  "pageSize": 200}`. Response: `{"data": [...], "page_number", "total_element_count",
  "total_page_count"}`. Read pages until `page_number + 1 >= total_page_count`.
- **Window.** From the saved position minus a 300 second overlap (late events),
  to now. First run: now minus `UNIFI_BACKFILL_HOURS` (default 24).
- **Event fields.** `id` (UUID), `timestamp` (ms), `category`, `subcategory`,
  `key`, `severity`, `status`, `title_raw`, `message_raw`, `parameters` (a
  mapping of name to an object), `target`.
- This is UniFi's internal API. It can change between releases, so the collector
  logs a clear warning, and bumps the error metric, when the response shape is
  not what it expects, instead of failing silently.

### 3.3 UniFi traffic flows (optional, `UNIFI_FLOWS=true`)

- Same login and CSRF handling as 3.2.
- `POST {UNIFI_URL}/proxy/network/v2/api/site/{UNIFI_SITE}/traffic-flows` with
  `{"timestampFrom", "timestampTo", "pageNumber", "pageSize": 200}`; same paging as
  the system log. Newest first. Each row's `time` is the flow's end time and is the
  position and record time; its `id` is unique and is the dedup key.
- Window: from the saved position minus 300 seconds, to now. First run: now minus
  `UNIFI_FLOWS_BACKFILL_HOURS` (default 1; a busy network produces about 300 000
  flows a day).
- Record: `source=flows`, `instance=unifi`, `action` (`allowed` or `blocked`),
  `client_ip`, `src_network`, `src_zone`, `dst_domain`, `dst_ip`, `dst_port`,
  `dst_country`, `dst_zone`, `dst_network`, `protocol`, `service`, `direction`,
  `risk`, `policy` (matching policy names, comma separated), `bytes_tx`, `bytes_rx`,
  `bytes_total`, `packets_total`, `count`, `duration_ms`, `flow_id`. Empty values are
  left out.
- **Names on local flows.** On a `local` (between networks) flow UniFi puts the
  *other* device's name and MAC on the source, while the IP is the real sender. So
  `client` and `client_mac` are written only for flows that leave the network; for
  local flows the same values are written as `peer` and `peer_mac`, and the message
  names the client by IP.
- A flow that UniFi updates later keeps its `id`, so only the first version is stored.

### 3.4 Cloudflare analytics (optional, `CLOUDFLARE_ANALYTICS=true`)

- Reads Cloudflare's GraphQL `httpRequestsAdaptiveGroups` dataset for one zone with a
  read-only token (Zone, Analytics, Read). `GET /zones?name=` finds the zone id once;
  `POST /graphql` reads the groups.
- Window: every poll reads the five-minute buckets that are at least 10 minutes old and
  were not read before (so late data has landed), at most one hour per query. Cloudflare
  returns at most 10 000 groups per query; a full window is counted as
  `netlog_dropped_total{reason="window_overflow"}` and logged. First run: back
  `CLOUDFLARE_BACKFILL_HOURS` (default 24). The state position is the exclusive end
  boundary already read, so a quiet period still moves it forward. When no new bucket
  has settled, no request is made.
- Groups are keyed by bucket, host, visitor address, country, status, probe category and
  security source; counts and bytes are summed. Record: `source=cloudflare`,
  `instance=<zone>`, `_time` (bucket start), `host`, `service` (host without the zone),
  `client_ip`, `country`, `status`, `status_class` (`2xx`...), `blocked`, `security`,
  `probe`, `secret`, `content_type` (Cloudflare's name for the response type: `html`, `json`, `txt`, `empty`...), `requests`, `bytes`. Empty values are left out.
- **Paths are never stored.** Each request path is classified by `probes.classify` and
  dropped; only the category survives (`env-file`, `vcs`, `cloud-credentials`, `keys`,
  `db-dump`, `config`, `backup`, `logs`, `system`, `admin-probe`). `secret=yes` marks every
  category except `admin-probe`. Ordinary paths are merged into one row per
  host, address, country and status.
- `blocked=yes` means status 403 or a Cloudflare firewall security source. It is a best
  effort: a 403 from the origin looks the same.
- Cloudflare's adaptive data can be sampled on busy zones; counts are then estimates.
- An auth, HTTP or GraphQL error raises a source error (retried with back-off); error
  text never contains the token.

### 3.5 Caddy access log (optional, `CADDY_ACCESS_LOG=<path>`)

Who reaches the names served by a Caddy reverse proxy. Caddy writes a JSON access log to a volume that the
collector mounts read-only; the collector also reads the rolled, uncompressed backups next to it
(`access-<time>-size.log`; compressed `.gz` backups are ignored, so Caddy must roll with `roll_uncompressed`).

- One record per minute, host, client address and status, with `requests` and `bytes`. Same field names as the
  Cloudflare records (`service`, `client_ip`, `status`, `status_class`, `blocked`, `requests`, `bytes`), so one
  dashboard style serves both. `service` is the host minus `CADDY_DOMAIN`; other hosts (an address, a stray name)
  become `(other)`, the bare domain `(root)`, and a host with odd characters `(invalid)`.
- `blocked=yes` means status 403.
- Only `ts`, `status`, `size`, `request.host` and `request.client_ip` (else `remote_ip`) are read. The path, query
  and headers are never read, so they cannot reach a record. Configure Caddy's `format filter` to delete them from the
  file as well.
- A minute is read once it is 5 seconds old. The state position is the exclusive end of the last minute read. Byte
  offsets are kept in memory per file (by inode); after a restart the files are re-read from the start and lines
  before the saved position are skipped, so nothing is sent twice.
- A missing log file is a source error (usually a volume that is not mounted), so the "source stalled" alert fires.
  Lines that are not JSON or lack a field are counted in `netlog_dropped_total` (`malformed`, `incomplete`).

### 3.6 Cisco Meraki dashboard (optional, `MERAKI_API_KEY`)

Which Wi-Fi clients are on which Meraki access point, and whether each AP is up. Useful when another system (for
example a UniFi gateway) only sees the APs as wired uplinks and so cannot tell Wi-Fi clients from wired ones.

- `GET` only, with `Authorization: Bearer <key>`: `/organizations` (only when `MERAKI_ORG_ID` is not set; the key must
  see exactly one organisation), `/organizations/{id}/devices/availabilities?productTypes[]=wireless` (the APs and
  their status: `online`, `alerting`, `offline` or `dormant`), then for each network that has an AP
  `/networks/{id}/clients?statuses[]=Online&timespan=<twice the poll interval, at least 300>`. Lists are read through
  the `Link: rel=next` header, at most 20 pages of 1000.
- **Redirects.** The API answers `api.<domain>` with a redirect to the shard that holds the organisation, and
  `requests` drops the `Authorization` header when a redirect changes host. The source therefore follows redirects
  itself (at most 3), carries the query along, and only follows one that stays `https` on the same registrable domain
  as `MERAKI_BASE_URL`; anything else is a source error and the key is not sent.
- **Snapshots.** Each poll writes one `feed=ap` record per AP (`ap_name`, `ap_serial`, `ap_mac`, `ap_status`,
  `ap_up` yes/no, `network`, `clients`) and one `feed=client` record per client that is online on Wi-Fi
  (`client_mac`, `client_ip`, `client`, `ssid`, `vlan`, `ap_name`, `ap_serial`, `os`, `manufacturer`, `sent_kb`,
  `recv_kb`, and `rssi` in dBm and `snr` in dB when Meraki has a reading). Wired clients, offline clients and clients without an SSID are left out. Record ids include the poll
  time, so a later poll is never treated as a duplicate; the state position is only the time of the last poll.
- **Signal.** One more call per poll, `/organizations/{id}/wireless/devices/signalQuality/byClient?timespan=<twice the
  poll interval, at least 600>`, returns each client's average RSSI (dBm) and SNR (dB) but not its AP, so the source
  joins it to the client list by MAC address (case-insensitive). The `ap` record gains `snr_avg` and `rssi_avg`, the
  averages over that AP's clients that have a reading. This endpoint is marked beta: if it fails, the poll still
  succeeds without signal and counts `signal_unavailable` in `netlog_dropped_total`. A client with no reading yet is
  skipped quietly; a reading of the wrong type is counted as `malformed_signal`. SNR is the figure to compare with
  UniFi's per-client `rssi` (UnPoller's `unpoller_client_rssi_db`), which is also signal above the noise floor.
- **Gauges** on `/metrics`, replaced on every poll so an AP that disappears disappears from the output:
  `netlog_meraki_ap_clients{ap_name,ap_serial}`, `netlog_meraki_ap_up{ap_name,ap_serial}` (1 for online or
  alerting, 0 for offline or dormant), `netlog_meraki_ssid_clients{ssid}`, and, for APs with readings,
  `netlog_meraki_ap_snr_db{ap_name,ap_serial}` and `netlog_meraki_ap_rssi_dbm{ap_name,ap_serial}`.
- Polls every `MERAKI_POLL_INTERVAL` seconds (default 300) instead of `POLL_INTERVAL`: a snapshot every minute adds
  nothing here. The health check allows three of the slowest source's intervals.
- Rows that are not objects, or lack a serial or MAC address, are counted in `netlog_dropped_total`
  (`malformed_device`, `malformed_client`). A reply that is not a list is a source error saying the shape changed.
  HTTP 401, 403 and 429 each give a specific message; none of them ever contains the key.
- The key inherits the permissions of the dashboard user that created it, and Meraki has no read-only key type. Create
  it from a separate user with read-only organisation access.

## 4. Output records

Every record is one JSON object per line with at least:

| Field | Meaning |
|---|---|
| `_time` | event time, RFC 3339 UTC |
| `_msg` | one readable sentence (UniFi events: the event's own sentence with its parameters filled in, e.g. "alice accessed UniFi Network using the web app. Source IP: 10.0.0.2"; falls back to the title plus key parameters) |
| `source` | `adguard` or `unifi` |
| `instance` | the AdGuard instance name, or `unifi` |

AdGuard records add: `client`, `client_name`, `domain` (no trailing dot),
`qtype`, `reason`, `blocked` (true/false), `rule`, `filter_list_id`, `upstream`,
`elapsed_ms`, `cached`, `answer`.

UniFi records add: `category`, `subcategory`, `key`, `severity`, `status`,
`title`, `message`, `event_id`, plus one field per parameter:

| Parameter shape | Fields written |
|---|---|
| object with `name` | `p_<param>` = the name |
| object with `ip` | `p_<param>_ip` |
| object with `hostname` | `p_<param>_host` |

for example `p_client`, `p_client_ip`, `p_interface`, `p_network`,
`p_trigger`, `p_src_client`, `p_dst_ip`. The full parameter object is also kept
as `params_json`.

Ingest URL: `{VLOGS_URL}/insert/jsonline?_stream_fields=source,instance&_time_field=_time&_msg_field=_msg`.
Batches of at most 1000 lines; success is HTTP 200 or 204.

## 5. Redaction (reduce detail later with one setting)

- `ADGUARD_REDACT_DOMAINS_FOR`: comma list of IPs or CIDRs. For those clients the
  `domain` and `answer` fields are replaced with `[redacted]`.
- `ADGUARD_EXCLUDE_CLIENTS`: comma list of IPs or CIDRs whose queries are not
  sent at all.
- `UNIFI_REDACT`: comma list of `KEY:PARAM` pairs. The named parameter is dropped
  from events with that `key` (for example `TRAFFIC_ROUTING_STARTED:TRIGGER`).

Redaction happens before anything leaves the process.

## 6. State and dedup

`STATE_DIR` (default `/state`) holds one JSON file per source and instance:
`{"position": <ms>, "seen": ["<id>", ...]}`. `seen` keeps the last 5000 ids
(UniFi: `id`; AdGuard: sha1 of `time|client|domain|qtype|reason`). Files are
written to a temporary name and renamed, so a crash never leaves a half-written
file. A missing or corrupt state file means a fresh start with the backfill
window.

## 7. Configuration

| Variable | Default | Meaning |
|---|---|---|
| `VLOGS_URL` | `http://victorialogs:9428` | VictoriaLogs base URL |
| `POLL_INTERVAL` | `60` | seconds between polls, per source |
| `STATE_DIR` | `/state` | state files |
| `LOG_LEVEL` | `INFO` | Python log level |
| `METRICS_PORT` | `9140` | metrics and health listener; `0` disables |
| `ADGUARD_INSTANCES` | empty | `name=url` pairs, comma separated; empty disables AdGuard |
| `ADGUARD_<NAME>_USER` / `_PASS` | none | basic auth for that instance; `<NAME>` is the instance name upper-cased |
| `ADGUARD_MAX_PAGES` | `20` | pages read per poll |
| `ADGUARD_REDACT_DOMAINS_FOR` | empty | see section 5 |
| `ADGUARD_EXCLUDE_CLIENTS` | empty | see section 5 |
| `UNIFI_URL` | empty | e.g. `https://gateway.example`; empty disables UniFi |
| `UNIFI_USER` / `UNIFI_PASS` | none | a read-only local account |
| `UNIFI_SITE` | `default` | site name |
| `UNIFI_VERIFY_TLS` | `false` | gateways usually use a self-signed certificate |
| `UNIFI_LOGS` | `all,threat-alert` | which `system-log` feeds to read |
| `UNIFI_BACKFILL_HOURS` | `24` | first-run window |
| `UNIFI_REDACT` | empty | see section 5 |
| `UNIFI_FLOWS` | `false` | read traffic flows too (needs `UNIFI_URL`); see 3.3 |
| `UNIFI_FLOWS_BACKFILL_HOURS` | `1` | first-run window for flows |
| `CLOUDFLARE_ANALYTICS` | `false` | read Cloudflare analytics for a zone (needs `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ZONE`); see 3.4 |
| `CLOUDFLARE_API_TOKEN` | none | read-only token (Zone, Analytics, Read); secret |
| `CLOUDFLARE_ZONE` | none | the zone (domain) to read; required when on |
| `CLOUDFLARE_BACKFILL_HOURS` | `24` | first-run window |
| `CADDY_ACCESS_LOG` | none | path of Caddy's JSON access log; setting it turns the source on; see 3.5 |
| `CADDY_DOMAIN` | none | the proxy's domain (for example `lan.example.com`); required when the log is set |
| `MERAKI_API_KEY` | none | dashboard API key of a read-only user; setting it turns the Meraki source on; secret; see 3.6 |
| `MERAKI_ORG_ID` | none | the organisation's number; needed only if the key sees more than one organisation |
| `MERAKI_BASE_URL` | `https://api.meraki.com/api/v1` | must be `https`; the key is only ever sent to this domain |
| `MERAKI_POLL_INTERVAL` | `300` | seconds between Meraki polls (at least 60) |

A source is enabled only when its URL variable is set. Missing credentials for
an enabled source is a start-up error with a clear message. Credentials are read
from the environment only and are never logged.

## 8. Metrics and health

An HTTP listener on `METRICS_PORT`:

- `GET /metrics`, Prometheus text format:
  `netlog_records_sent_total{source,instance}`,
  `netlog_poll_errors_total{source,instance}`,
  `netlog_last_success_timestamp_seconds{source,instance}`,
  `netlog_dropped_total{source,instance,reason}`, and the Meraki gauges in 3.6 when that source is on.
- `GET /healthz`: 200 when every enabled source succeeded within three poll
  intervals, otherwise 503.

## 9. Failure handling

- Network errors and non-2xx responses: log once per poll at WARNING, count the
  error, keep the position, retry next poll with exponential backoff capped at
  five minutes.
- VictoriaLogs unreachable: all sources keep their positions, so nothing is lost
  while it is down, up to what each source still retains.
- One source failing never stops another.
- `SIGTERM`: finish the current batch, save state, exit 0.

## 10. Security

- Runs as a non-root user; no shell, no extra packages beyond `requests`.
- Only ever issues `GET` to AdGuard, Cloudflare and Meraki and `POST` search requests to UniFi's
  read-only log API; no configuration changes. The Meraki key is sent only to the configured domain (3.6).
- Use a dedicated, read-only account for each system.
- The state directory contains event ids only, not credentials.

## 11. Testing

`pytest`, with HTTP mocked (the `responses` library) and synthetic payloads built
in `tests/conftest.py`, plus one end-to-end test that runs the real process
against fake AdGuard and VictoriaLogs servers. Must cover: AdGuard paging and the stop condition; the
`blocked` mapping for each reason; UniFi login, CSRF handling and re-login;
UniFi paging and overlap; parameter flattening; dedup across overlapping polls;
redaction rules; state written only after a successful send; atomic state file
writes; corrupt state recovery; metrics output; the failure and backoff paths.

## 12. Build and release

`Dockerfile`: `python:3.12-slim`, non-root user, `requests` pinned in
`requirements.txt`, entrypoint `python -m netlog_collector`. GitHub Actions on
push to `main`: run the tests, build, and push
`ghcr.io/calmstilton/netlog-collector:latest` and `:sha-<short>` with the
`org.opencontainers.image.source` label, after checking that the image refuses to
start with nothing configured. `latest` is the tag consumers follow.
