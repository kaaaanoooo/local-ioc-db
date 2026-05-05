# Database schema

`local-ioc-db` uses SQLite and creates three tables.

## `iocs`

Stores the normalized IOC itself.

| Column | Description |
|---|---|
| `id` | Internal primary key |
| `value` | Original/latest value inserted |
| `value_norm` | Normalized value used for matching; unique |
| `type` | `ip`, `domain`, `url`, `hash_md5`, `hash_sha1`, `hash_sha256` |
| `confidence` | Integer confidence score |
| `tags` | Comma-separated tags |
| `active` | `1` active, `0` inactive/soft-deleted |
| `first_seen` | First time observed by this local DB |
| `last_seen` | Last time observed by this local DB |
| `manual` | `1` if manually added |

## `ioc_sources`

Stores the relationship between an IOC and the source/feed that reported it.

| Column | Description |
|---|---|
| `id` | Internal primary key |
| `ioc_id` | Foreign key to `iocs.id` |
| `source` | Feed/source name |
| `active` | Whether this source currently still reports the IOC |
| `first_seen` | First seen from this source |
| `last_seen` | Last seen from this source |
| `metadata` | JSON metadata from the parser |

## `ingest_runs`

Stores ingestion history.

| Column | Description |
|---|---|
| `id` | Internal primary key |
| `source` | Source/feed name |
| `started_at` | Start timestamp |
| `ended_at` | End timestamp |
| `status` | `running`, `ok`, or `error` |
| `inserted_or_updated` | Number of parsed IOCs inserted/updated |
| `pruned` | Number of stale source links deactivated/deleted |
| `error` | Error message, if any |
