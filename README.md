# netlog-collector

A small container that copies two kinds of network log into
[VictoriaLogs](https://docs.victoriametrics.com/victorialogs/) so they can be
searched and graphed in Grafana:

- **AdGuard Home query logs** (one or more instances): every DNS lookup, per
  client, with whether it was blocked and why.
- **UniFi Network system log**: firewall blocks, policy-based routing,
  VPN sessions, admin audit entries, client joins and leaves, and threat
  (IPS / honeypot) alerts.

Neither AdGuard Home nor UniFi can push these to a log store by themselves, so
this polls their HTTP APIs and writes new entries as JSON lines.

**Status:** working; run by the author. Design: [docs/design.md](docs/design.md). Tests: `pip install -r requirements.txt -r requirements-dev.txt && python -m pytest`.

## Run

```yaml
services:
  netlog-collector:
    image: ghcr.io/calmstilton/netlog-collector:latest
    restart: unless-stopped
    environment:
      VLOGS_URL: http://victorialogs:9428
      ADGUARD_INSTANCES: "primary=http://adguard-1.example:80,backup=http://adguard-2.example:8080"
      ADGUARD_PRIMARY_USER: reader
      ADGUARD_PRIMARY_PASS: change-me
      ADGUARD_BACKUP_USER: reader
      ADGUARD_BACKUP_PASS: change-me
      UNIFI_URL: https://gateway.example
      UNIFI_USER: readonly-user
      UNIFI_PASS: change-me
    volumes:
      - collector_state:/state
```

Add `UNIFI_FLOWS: "true"` to also record every connection the gateway saw (allowed
and blocked) from UniFi's traffic-flows data; it is off by default because it is
high volume.

All settings are environment variables; see the table in
[docs/design.md](docs/design.md#configuration). Keep credentials out of
version control (for example as stack variables in your orchestrator).

## Licence

MIT.
