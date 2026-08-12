# GuardianDNS

A DNS sinkhole with a live web dashboard. It intercepts DNS queries, blocks known ad/tracker/malware domains by returning a dead-end address, forwards everything else upstream, and logs the result to a local database.

## How it works

```
client → dns_server.py → blocklist check ─┬─ blocked  → returns 0.0.0.0
                                          └─ allowed  → forwards to 8.8.8.8
                                                ↓
                                        dns_queries.db
                                                ↓
                                        app.py (Flask dashboard)
```

## Components

| File | Purpose |
|---|---|
| `dns_server.py` | Threaded UDP DNS server. Blocklist matching, upstream forwarding, query logging. |
| `app.py` | Flask dashboard showing the 100 most recent queries. |
| `discovery.py` | Scans the local network for active hosts. |
| `monitor.py` | Watches live connections and records them to `activity.json`. |
| `intelligence.py` | Enriches IPs with geolocation/ownership via ip-api.com and assigns a risk level. |
| `database.py` | Schema setup for the SQLite log. |

Blocklist matching walks up the domain hierarchy, so blocking `example.com` also blocks `ads.example.com`.

## Setup

```bash
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS/Linux

pip install flask dnslib requests
python database.py             # create the database
```

## Running

Two processes, two terminals:

```bash
python dns_server.py           # DNS server on port 53530
python app.py                  # dashboard at http://127.0.0.1:5000
```

Test a lookup against it:

```bash
nslookup -port=53530 doubleclick.net 127.0.0.1
```

A blocked domain resolves to `0.0.0.0`.

### Port 53530 vs port 53

The server defaults to **53530** for development, since binding port 53 requires root/Administrator and conflicts with the system resolver. To use it as a real DNS server, change `PORT` in `dns_server.py` to `53` and point your client's DNS setting at the host.

## Configuration

Blocklist lives in `BLOCKLIST` in `dns_server.py`. Upstream resolver is `UPSTREAM_DNS_SERVER` (defaults to `8.8.8.8`).

## Privacy note

`activity.json` and `dns_queries.db` are **runtime artifacts containing real network activity** from whatever machine runs this — observed IPs, resolved domains, timestamps. Both are gitignored deliberately. `activity.sample.json` shows the expected format using [RFC 5737](https://datatracker.ietf.org/doc/html/rfc5737) documentation addresses.

If you fork this, keep those entries in `.gitignore`.

## Known limitations

- `intelligence.py` scores risk partly by country of origin against a hardcoded list. This is a coarse heuristic — geolocation says nothing about intent, and it will produce false positives on legitimate infrastructure hosted in those regions. Treat the output as a weak signal.
- ip-api.com's free tier rate-limits at 45 requests/minute; the code sleeps 0.5s between calls to stay under it.
- The blocklist is hardcoded rather than loaded from a threat feed.

## License

Not yet licensed. Add one before reuse.
