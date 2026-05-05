#!/usr/bin/env python3
"""Local IOC DB CLI.

A small local threat-intelligence utility that downloads public IOC feeds,
stores normalized IOCs in SQLite, and checks mixed wordlists against them.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlparse, urlunparse

import requests

DB_DEFAULT = "iocs.db"


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    parser: str
    confidence: int
    tags: str
    enabled: bool = True


DEFAULT_SOURCES: list[Source] = [
    Source(
        name="urlhaus_recent",
        url="https://urlhaus.abuse.ch/downloads/csv_recent/",
        parser="urlhaus_csv",
        confidence=85,
        tags="malware,urlhaus,url",
    ),
    Source(
        name="feodo_tracker_ipblocklist",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        parser="csv_first_col_ip",
        confidence=90,
        tags="botnet,c2,feodo",
    ),
    Source(
        name="sslbl_cert_sha1",
        url="https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
        parser="csv_first_col_hash",
        confidence=80,
        tags="sslbl,certificate,sha1",
    ),
    Source(
        name="stevenblack_hosts",
        url="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        parser="hosts_file",
        confidence=60,
        tags="hosts,domain,blocklist",
    ),
    Source(
        name="emergingthreats_compromised_ips",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        parser="line_ip",
        confidence=75,
        tags="emergingthreats,compromised,ip",
    ),
]


IOCRow = sqlite3.Row
ParsedIOC = tuple[str, dict[str, Any]]
ParserFunc = Callable[[str], Iterable[ParsedIOC]]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str) -> None:
    conn = connect(db_path)
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            value TEXT NOT NULL,
            value_norm TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL,
            confidence INTEGER NOT NULL DEFAULT 50,
            tags TEXT,
            active INTEGER NOT NULL DEFAULT 1,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            manual INTEGER NOT NULL DEFAULT 0
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc_id INTEGER NOT NULL,
            source TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            metadata TEXT,
            UNIQUE(ioc_id, source),
            FOREIGN KEY(ioc_id) REFERENCES iocs(id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ingest_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            status TEXT NOT NULL,
            inserted_or_updated INTEGER NOT NULL DEFAULT 0,
            pruned INTEGER NOT NULL DEFAULT 0,
            error TEXT
        )
        """
    )

    cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_value_norm ON iocs(value_norm)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_active ON iocs(active)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_ioc_sources_source ON ioc_sources(source)")

    conn.commit()
    conn.close()


def merge_tags(old_tags: str | None, new_tags: str | None) -> str:
    items: set[str] = set()

    for block in [old_tags, new_tags]:
        if not block:
            continue
        for item in block.split(","):
            item = item.strip()
            if item:
                items.add(item)

    return ",".join(sorted(items))


def refang(value: str) -> str:
    value = value.strip()
    replacements = {
        "[.]": ".",
        "(.)": ".",
        "{.}": ".",
        "hxxp://": "http://",
        "hxxps://": "https://",
        "hxxp[:]//": "http://",
        "hxxps[:]//": "https://",
        "[:]": ":",
    }
    for old, new in replacements.items():
        value = value.replace(old, new)
    return value.strip()


def normalize_url(value: str) -> str:
    parsed = urlparse(value)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or ""
    query = parsed.query or ""
    return urlunparse((scheme, netloc, path, "", query, ""))


def normalize_ioc(value: str) -> tuple[str, str]:
    value = refang(value)
    value = value.strip().strip('"').strip("'").strip()

    if not value:
        return "", "unknown"

    value_no_brackets = value.strip("[](){}")

    try:
        ip_obj = ipaddress.ip_address(value_no_brackets)
        return str(ip_obj), "ip"
    except ValueError:
        pass

    lowered = value.lower()

    if re.fullmatch(r"[a-f0-9]{32}", lowered):
        return lowered, "hash_md5"

    if re.fullmatch(r"[a-f0-9]{40}", lowered):
        return lowered, "hash_sha1"

    if re.fullmatch(r"[a-f0-9]{64}", lowered):
        return lowered, "hash_sha256"

    if lowered.startswith("http://") or lowered.startswith("https://"):
        try:
            return normalize_url(value), "url"
        except Exception:
            return lowered, "url"

    domain_candidate = lowered.strip(".")
    if re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}", domain_candidate):
        return domain_candidate, "domain"

    return lowered, "unknown"


def extract_domain_from_url(url: str) -> str | None:
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        if host:
            host = host.lower().strip(".")
            if normalize_ioc(host)[1] == "domain":
                return host
    except Exception:
        return None
    return None


def insert_or_update_ioc(
    conn: sqlite3.Connection,
    value: str,
    source: str,
    confidence: int = 50,
    tags: str = "",
    metadata: dict[str, Any] | None = None,
    manual: bool = False,
) -> int | None:
    value = value.strip()
    value_norm, ioc_type = normalize_ioc(value)

    if not value_norm or ioc_type == "unknown":
        return None

    ts = utc_now()
    cur = conn.cursor()

    cur.execute("SELECT * FROM iocs WHERE value_norm = ?", (value_norm,))
    row = cur.fetchone()

    if row:
        new_tags = merge_tags(row["tags"], tags)
        new_confidence = max(int(row["confidence"]), int(confidence))

        cur.execute(
            """
            UPDATE iocs
            SET value = ?, type = ?, confidence = ?, tags = ?, active = 1,
                last_seen = ?, manual = CASE WHEN manual = 1 OR ? = 1 THEN 1 ELSE 0 END
            WHERE id = ?
            """,
            (value, ioc_type, new_confidence, new_tags, ts, 1 if manual else 0, row["id"]),
        )
        ioc_id = int(row["id"])
    else:
        cur.execute(
            """
            INSERT INTO iocs(value, value_norm, type, confidence, tags, active, first_seen, last_seen, manual)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (value, value_norm, ioc_type, int(confidence), tags, ts, ts, 1 if manual else 0),
        )
        ioc_id = int(cur.lastrowid)

    metadata_json = json.dumps(metadata or {}, ensure_ascii=False)

    cur.execute(
        """
        INSERT INTO ioc_sources(ioc_id, source, active, first_seen, last_seen, metadata)
        VALUES (?, ?, 1, ?, ?, ?)
        ON CONFLICT(ioc_id, source)
        DO UPDATE SET active = 1, last_seen = excluded.last_seen, metadata = excluded.metadata
        """,
        (ioc_id, source, ts, ts, metadata_json),
    )

    return ioc_id


def parse_urlhaus_csv(text: str) -> Iterable[ParsedIOC]:
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    reader = csv.reader(lines)

    for row in reader:
        if len(row) < 3:
            continue

        url = row[2].strip().strip('"')
        if url.startswith(("http://", "https://")):
            yield url, {"feed_type": "url"}

            domain = extract_domain_from_url(url)
            if domain:
                yield domain, {"feed_type": "domain", "extracted_from_url": url}


def parse_csv_first_col_ip(text: str) -> Iterable[ParsedIOC]:
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        try:
            row = next(csv.reader([line]))
        except Exception:
            continue

        if not row:
            continue

        candidate = row[0].strip().strip('"')
        if normalize_ioc(candidate)[1] == "ip":
            yield candidate, {"feed_type": "ip"}


def parse_csv_first_col_hash(text: str) -> Iterable[ParsedIOC]:
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        try:
            row = next(csv.reader([line]))
        except Exception:
            continue

        if not row:
            continue

        candidate = row[0].strip().strip('"')
        ioc_type = normalize_ioc(candidate)[1]
        if ioc_type in {"hash_md5", "hash_sha1", "hash_sha256"}:
            yield candidate, {"feed_type": ioc_type}


def parse_hosts_file(text: str) -> Iterable[ParsedIOC]:
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split()
        if len(parts) < 2:
            continue

        domain = parts[1].strip().lower()
        if domain in {"localhost", "localhost.localdomain", "broadcasthost"}:
            continue

        if normalize_ioc(domain)[1] == "domain":
            yield domain, {"feed_type": "domain"}


def parse_line_ip(text: str) -> Iterable[ParsedIOC]:
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        candidate = line.split()[0].strip()
        if normalize_ioc(candidate)[1] == "ip":
            yield candidate, {"feed_type": "ip"}


PARSERS: dict[str, ParserFunc] = {
    "urlhaus_csv": parse_urlhaus_csv,
    "csv_first_col_ip": parse_csv_first_col_ip,
    "csv_first_col_hash": parse_csv_first_col_hash,
    "hosts_file": parse_hosts_file,
    "line_ip": parse_line_ip,
}


def download_text(url: str, timeout: int = 60) -> str:
    headers = {"User-Agent": "local-ioc-db/1.0"}
    response = requests.get(url, headers=headers, timeout=timeout)
    response.raise_for_status()
    return response.text


def start_ingest_run(conn: sqlite3.Connection, source: str) -> int:
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO ingest_runs(source, started_at, status) VALUES (?, ?, ?)",
        (source, utc_now(), "running"),
    )
    conn.commit()
    return int(cur.lastrowid)


def finish_ingest_run(
    conn: sqlite3.Connection,
    run_id: int,
    status: str,
    inserted_or_updated: int = 0,
    pruned: int = 0,
    error: str | None = None,
) -> None:
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE ingest_runs
        SET ended_at = ?, status = ?, inserted_or_updated = ?, pruned = ?, error = ?
        WHERE id = ?
        """,
        (utc_now(), status, inserted_or_updated, pruned, error, run_id),
    )
    conn.commit()


def prune_source(conn: sqlite3.Connection, source: str, seen_ioc_ids: set[int], hard_delete: bool = False) -> int:
    cur = conn.cursor()

    cur.execute("SELECT ioc_id FROM ioc_sources WHERE source = ? AND active = 1", (source,))
    existing_ids = {int(row["ioc_id"]) for row in cur.fetchall()}
    stale_ids = existing_ids - seen_ioc_ids

    if not stale_ids:
        return 0

    placeholders = ",".join("?" for _ in stale_ids)

    if hard_delete:
        cur.execute(
            f"DELETE FROM ioc_sources WHERE source = ? AND ioc_id IN ({placeholders})",
            [source, *list(stale_ids)],
        )
    else:
        cur.execute(
            f"UPDATE ioc_sources SET active = 0 WHERE source = ? AND ioc_id IN ({placeholders})",
            [source, *list(stale_ids)],
        )

    for ioc_id in stale_ids:
        cur.execute("SELECT COUNT(*) AS c FROM ioc_sources WHERE ioc_id = ? AND active = 1", (ioc_id,))
        active_sources = int(cur.fetchone()["c"])

        cur.execute("SELECT manual FROM iocs WHERE id = ?", (ioc_id,))
        row = cur.fetchone()
        manual = int(row["manual"]) if row else 0

        if active_sources == 0 and manual == 0:
            if hard_delete:
                cur.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
            else:
                cur.execute("UPDATE iocs SET active = 0 WHERE id = ?", (ioc_id,))

    return len(stale_ids)


def update_sources(db_path: str, prune: bool = False, hard_delete: bool = False) -> None:
    init_db(db_path)
    conn = connect(db_path)

    for source in DEFAULT_SOURCES:
        if not source.enabled:
            continue

        print(f"[+] Updating source: {source.name}")
        run_id = start_ingest_run(conn, source.name)

        try:
            parser = PARSERS[source.parser]
            text = download_text(source.url)

            seen_ioc_ids: set[int] = set()
            count = 0

            for value, metadata in parser(text):
                ioc_id = insert_or_update_ioc(
                    conn=conn,
                    value=value,
                    source=source.name,
                    confidence=source.confidence,
                    tags=source.tags,
                    metadata=metadata,
                    manual=False,
                )

                if ioc_id is not None:
                    seen_ioc_ids.add(ioc_id)
                    count += 1

            pruned = 0
            if prune:
                pruned = prune_source(conn=conn, source=source.name, seen_ioc_ids=seen_ioc_ids, hard_delete=hard_delete)

            conn.commit()
            finish_ingest_run(conn, run_id, "ok", count, pruned)
            print(f"    inserted/updated={count} pruned={pruned}")

        except Exception as exc:
            conn.rollback()
            finish_ingest_run(conn, run_id, "error", 0, 0, str(exc))
            print(f"[!] Error updating {source.name}: {exc}")

    conn.close()


def search_ioc(db_path: str, value: str, include_inactive: bool = False) -> list[IOCRow]:
    conn = connect(db_path)
    value_norm, _ = normalize_ioc(value)

    if not value_norm:
        return []

    sql = """
    SELECT
        i.id,
        i.value,
        i.value_norm,
        i.type,
        i.confidence,
        i.tags,
        i.active,
        i.first_seen,
        i.last_seen,
        GROUP_CONCAT(s.source || ':' || s.active, ',') AS sources
    FROM iocs i
    LEFT JOIN ioc_sources s ON i.id = s.ioc_id
    WHERE i.value_norm = ?
    """

    params: list[Any] = [value_norm]

    if not include_inactive:
        sql += " AND i.active = 1"

    sql += " GROUP BY i.id ORDER BY i.confidence DESC"

    cur = conn.cursor()
    cur.execute(sql, params)
    rows = cur.fetchall()
    conn.close()
    return rows


def print_search_results(rows: list[IOCRow]) -> None:
    if not rows:
        print("[-] No match")
        return

    for row in rows:
        print("[MATCH]")
        print(f"  value       : {row['value']}")
        print(f"  normalized  : {row['value_norm']}")
        print(f"  type        : {row['type']}")
        print(f"  confidence  : {row['confidence']}")
        print(f"  active      : {bool(row['active'])}")
        print(f"  first_seen  : {row['first_seen']}")
        print(f"  last_seen   : {row['last_seen']}")
        print(f"  tags        : {row['tags']}")
        print(f"  sources     : {row['sources']}")


def check_file(db_path: str, input_file: str, output_file: str | None = None, include_inactive: bool = False) -> None:
    path = Path(input_file)

    if not path.exists():
        print(f"[!] File not found: {input_file}")
        sys.exit(1)

    conn = connect(db_path)
    cur = conn.cursor()

    out_handle = None
    writer = None

    if output_file:
        out_handle = open(output_file, "w", newline="", encoding="utf-8")
        writer = csv.writer(out_handle)
        writer.writerow(["input", "normalized", "type", "matched_value", "confidence", "active", "tags", "sources"])

    total = 0
    matches = 0

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            raw = line.strip()

            if not raw or raw.startswith("#"):
                continue

            total += 1
            value_norm, ioc_type = normalize_ioc(raw)

            if not value_norm or ioc_type == "unknown":
                continue

            sql = """
            SELECT
                i.value,
                i.value_norm,
                i.type,
                i.confidence,
                i.active,
                i.tags,
                GROUP_CONCAT(s.source || ':' || s.active, ',') AS sources
            FROM iocs i
            LEFT JOIN ioc_sources s ON i.id = s.ioc_id
            WHERE i.value_norm = ?
            """

            params: list[Any] = [value_norm]

            if not include_inactive:
                sql += " AND i.active = 1"

            sql += " GROUP BY i.id"

            cur.execute(sql, params)
            rows = cur.fetchall()

            for row in rows:
                matches += 1
                print(
                    f"[MATCH] {raw} type={row['type']} confidence={row['confidence']} "
                    f"active={bool(row['active'])} sources={row['sources']} tags={row['tags']}"
                )

                if writer:
                    writer.writerow([
                        raw,
                        value_norm,
                        ioc_type,
                        row["value"],
                        row["confidence"],
                        row["active"],
                        row["tags"],
                        row["sources"],
                    ])

    if out_handle:
        out_handle.close()

    conn.close()

    print(f"[+] Checked: {total}")
    print(f"[+] Matches: {matches}")

    if output_file:
        print(f"[+] Results written to: {output_file}")


def add_manual_ioc(db_path: str, value: str, confidence: int, tags: str, source: str = "manual") -> None:
    init_db(db_path)
    conn = connect(db_path)

    ioc_id = insert_or_update_ioc(
        conn=conn,
        value=value,
        source=source,
        confidence=confidence,
        tags=tags,
        metadata={"manual": True},
        manual=True,
    )

    conn.commit()
    conn.close()

    if ioc_id:
        print(f"[+] IOC added/updated: {value}")
    else:
        print(f"[!] Invalid IOC: {value}")


def delete_ioc(db_path: str, value: str, hard: bool = False) -> None:
    conn = connect(db_path)
    cur = conn.cursor()

    value_norm, _ = normalize_ioc(value)

    if not value_norm:
        print("[!] Invalid IOC")
        return

    cur.execute("SELECT id FROM iocs WHERE value_norm = ?", (value_norm,))
    row = cur.fetchone()

    if not row:
        print("[-] IOC not found")
        conn.close()
        return

    ioc_id = int(row["id"])

    if hard:
        cur.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
        print(f"[+] IOC hard-deleted: {value_norm}")
    else:
        cur.execute("UPDATE iocs SET active = 0 WHERE id = ?", (ioc_id,))
        cur.execute("UPDATE ioc_sources SET active = 0 WHERE ioc_id = ?", (ioc_id,))
        print(f"[+] IOC deactivated: {value_norm}")

    conn.commit()
    conn.close()


def stats(db_path: str) -> None:
    conn = connect(db_path)
    cur = conn.cursor()

    print("[+] IOC stats by type")
    cur.execute("SELECT type, active, COUNT(*) AS c FROM iocs GROUP BY type, active ORDER BY type, active DESC")

    for row in cur.fetchall():
        state = "active" if row["active"] else "inactive"
        print(f"  {row['type']:12} {state:8} {row['c']}")

    print("\n[+] IOC stats by source")
    cur.execute("SELECT source, active, COUNT(*) AS c FROM ioc_sources GROUP BY source, active ORDER BY source, active DESC")

    for row in cur.fetchall():
        state = "active" if row["active"] else "inactive"
        print(f"  {row['source']:35} {state:8} {row['c']}")

    print("\n[+] Last ingest runs")
    cur.execute(
        """
        SELECT source, started_at, ended_at, status, inserted_or_updated, pruned, error
        FROM ingest_runs
        ORDER BY id DESC
        LIMIT 10
        """
    )

    for row in cur.fetchall():
        print(
            f"  {row['started_at']} | {row['source']} | status={row['status']} "
            f"updated={row['inserted_or_updated']} pruned={row['pruned']} error={row['error']}"
        )

    conn.close()


def list_sources() -> None:
    for src in DEFAULT_SOURCES:
        print(f"- {src.name}")
        print(f"  url        : {src.url}")
        print(f"  parser     : {src.parser}")
        print(f"  confidence : {src.confidence}")
        print(f"  tags       : {src.tags}")
        print(f"  enabled    : {src.enabled}")


def export_iocs(db_path: str, ioc_type: str | None, output_file: str, active_only: bool = True) -> None:
    conn = connect(db_path)
    cur = conn.cursor()

    sql = "SELECT DISTINCT value_norm FROM iocs WHERE 1=1"
    params: list[Any] = []

    if active_only:
        sql += " AND active = 1"

    if ioc_type:
        sql += " AND type = ?"
        params.append(ioc_type)

    sql += " ORDER BY value_norm"

    cur.execute(sql, params)
    rows = cur.fetchall()

    with open(output_file, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(row["value_norm"] + "\n")

    conn.close()
    print(f"[+] Exported {len(rows)} IOCs to {output_file}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local IOC SQLite database with public feed ingestion and CRUD operations")
    parser.add_argument("--db", default=DB_DEFAULT, help=f"SQLite database path. Default: {DB_DEFAULT}")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="Initialize SQLite database")

    update_parser = sub.add_parser("update", help="Download feeds and update database")
    update_parser.add_argument("--prune", action="store_true", help="Deactivate IOCs no longer present in each source")
    update_parser.add_argument("--hard-delete", action="store_true", help="Physically delete stale IOCs with no active sources")

    search_parser = sub.add_parser("search", help="Search one IOC")
    search_parser.add_argument("value", help="IOC value")
    search_parser.add_argument("--include-inactive", action="store_true", help="Include inactive/deactivated IOCs")

    check_parser = sub.add_parser("check-file", help="Check a mixed wordlist against the database")
    check_parser.add_argument("file", help="Input file with IPs, domains, URLs or hashes")
    check_parser.add_argument("-o", "--output", help="Optional CSV output file")
    check_parser.add_argument("--include-inactive", action="store_true", help="Include inactive/deactivated IOCs")

    add_parser = sub.add_parser("add", help="Add or update a manual IOC")
    add_parser.add_argument("value", help="IOC value")
    add_parser.add_argument("--confidence", type=int, default=50)
    add_parser.add_argument("--tags", default="manual")
    add_parser.add_argument("--source", default="manual")

    delete_parser = sub.add_parser("delete", help="Deactivate or hard-delete one IOC")
    delete_parser.add_argument("value", help="IOC value")
    delete_parser.add_argument("--hard", action="store_true", help="Hard delete from DB")

    export_parser = sub.add_parser("export", help="Export IOCs to a text file")
    export_parser.add_argument("-t", "--type", help="ip, domain, url, hash_md5, hash_sha1, hash_sha256")
    export_parser.add_argument("-o", "--output", required=True)
    export_parser.add_argument("--include-inactive", action="store_true", help="Export inactive IOCs too")

    sub.add_parser("stats", help="Show database statistics")
    sub.add_parser("sources", help="List configured sources")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "init":
        init_db(args.db)
        print(f"[+] Database initialized: {args.db}")

    elif args.command == "update":
        update_sources(db_path=args.db, prune=args.prune, hard_delete=args.hard_delete)

    elif args.command == "search":
        rows = search_ioc(db_path=args.db, value=args.value, include_inactive=args.include_inactive)
        print_search_results(rows)

    elif args.command == "check-file":
        check_file(db_path=args.db, input_file=args.file, output_file=args.output, include_inactive=args.include_inactive)

    elif args.command == "add":
        add_manual_ioc(db_path=args.db, value=args.value, confidence=args.confidence, tags=args.tags, source=args.source)

    elif args.command == "delete":
        delete_ioc(db_path=args.db, value=args.value, hard=args.hard)

    elif args.command == "stats":
        stats(args.db)

    elif args.command == "sources":
        list_sources()

    elif args.command == "export":
        export_iocs(db_path=args.db, ioc_type=args.type, output_file=args.output, active_only=not args.include_inactive)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
