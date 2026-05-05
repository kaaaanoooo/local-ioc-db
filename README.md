# local-ioc-db

A lightweight local IOC database for labs, DFIR workflows and small defensive projects.

`local-ioc-db` downloads public IOC feeds, normalizes IPs/domains/URLs/hashes, stores them in SQLite, and lets you check mixed wordlists against your local database.

It is intentionally simple: no MISP, no OpenCTI, no Docker stack, no API keys.

## Features

- Download public feeds with no API key.
- Store IOCs in a local SQLite database.
- Normalize common IOC formats:
  - IP addresses
  - domains
  - URLs
  - MD5/SHA1/SHA256 hashes
  - defanged values like `evil[.]com` or `hxxp[:]//evil[.]com/payload.exe`
- Track sources per IOC.
- Track ingestion runs.
- Soft-delete stale IOCs with `--prune`.
- Hard-delete when explicitly requested.
- Check mixed wordlists against the local database.
- Export IP/domain/URL/hash lists.
- Manual CRUD operations for custom IOCs.

## Default feeds

The current default feeds are:

| Source | IOC types |
|---|---|
| URLhaus recent CSV | URLs and extracted domains |
| Feodo Tracker IP blocklist | IPs |
| SSLBL certificate blacklist | SHA1 certificate fingerprints |
| StevenBlack hosts | Domains |
| Emerging Threats compromised IPs | IPs |

Review each provider's licensing/usage terms before redistribution or commercial use.

## Install

### Option A: editable install

```bash
python3 -m venv venv
source venv/bin/activate
pip install -e .
```

Then use:

```bash
iocdb --help
```

### Option B: run as a module

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m local_ioc_db --help
```

## Quick start

Initialize the database:

```bash
iocdb init
```

Download and ingest the default feeds:

```bash
iocdb update
```

Show statistics:

```bash
iocdb stats
```

Search one IOC:

```bash
iocdb search 8.8.8.8
iocdb search example.com
iocdb search 'hxxp[:]//evil[.]example/payload.exe'
```

Check a mixed wordlist:

```bash
iocdb check-file examples/wordlist.txt
```

Save matches to CSV:

```bash
iocdb check-file examples/wordlist.txt -o results.csv
```

## CRUD operations

Add a manual IOC:

```bash
iocdb add evil.example --confidence 90 --tags "manual,lab,suspicious"
```

Deactivate an IOC without physically deleting it:

```bash
iocdb delete evil.example
```

Hard-delete an IOC:

```bash
iocdb delete evil.example --hard
```

Search inactive IOCs too:

```bash
iocdb search evil.example --include-inactive
```

## Updating and pruning

Normal update:

```bash
iocdb update
```

Update and deactivate IOCs that no longer appear in their original source:

```bash
iocdb update --prune
```

Physically delete stale IOCs that have no active source and were not manually added:

```bash
iocdb update --prune --hard-delete
```

Recommended default for labs:

```bash
iocdb update --prune
```

Soft deletion is safer because it preserves historical context.

## Export lists

Export active IPs:

```bash
iocdb export --type ip -o malicious_ips.txt
```

Export active domains:

```bash
iocdb export --type domain -o malicious_domains.txt
```

Export active URLs:

```bash
iocdb export --type url -o malicious_urls.txt
```

Export SHA1 hashes:

```bash
iocdb export --type hash_sha1 -o malicious_sha1.txt
```

Export all active IOCs:

```bash
iocdb export -o all_iocs.txt
```

## Database location

By default, the database is created as:

```text
iocs.db
```

Use a custom path:

```bash
iocdb --db /opt/iocdb/iocs.db update --prune
```

## Cron example

Update daily at 08:00:

```cron
0 8 * * * cd /opt/local-ioc-db && /opt/local-ioc-db/venv/bin/iocdb update --prune >> /opt/local-ioc-db/ioc_update.log 2>&1
```

## Example workflow with Zeek

Extract DNS queries from a Zeek `dns.log`:

```bash
cat dns.log | zeek-cut query | sort -u > domains.txt
```

Check them against the local IOC DB:

```bash
iocdb check-file domains.txt -o zeek_dns_matches.csv
```

Extract IPs from `conn.log`:

```bash
cat conn.log | zeek-cut id.orig_h id.resp_h | tr '\t' '\n' | sort -u > ips.txt
```

Check them:

```bash
iocdb check-file ips.txt -o zeek_ip_matches.csv
```

## SQLite inspection

```bash
sqlite3 iocs.db
```

Useful queries:

```sql
.tables
.schema iocs
.schema ioc_sources
SELECT type, active, COUNT(*) FROM iocs GROUP BY type, active;
SELECT source, active, COUNT(*) FROM ioc_sources GROUP BY source, active;
SELECT * FROM ingest_runs ORDER BY id DESC LIMIT 5;
.quit
```

## Development

Install development dependencies:

```bash
pip install -r requirements-dev.txt
pip install -e .
```

Run tests:

```bash
pytest -q
```

Run linting:

```bash
ruff check .
```

## Project structure

```text
local-ioc-db/
├── local_ioc_db/
│   ├── __init__.py
│   ├── __main__.py
│   └── iocdb.py
├── examples/
│   └── wordlist.txt
├── docs/
│   ├── DATABASE_SCHEMA.md
│   └── FEEDS.md
├── tests/
│   └── test_normalize.py
├── .github/workflows/
│   └── python.yml
├── .gitignore
├── LICENSE
├── Makefile
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## Safety and limitations

This tool is for defensive analysis, lab work and local CTI enrichment.

Important limitations:

- Feed quality varies by provider.
- A match does not automatically mean compromise.
- Many public blocklists include noisy or low-context indicators.
- Old IOCs may no longer be malicious.
- Use confidence, tags, source and timestamps when triaging.

## License

MIT.
