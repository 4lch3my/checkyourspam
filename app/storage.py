from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite


class Storage:
    """Async SQLite persistence for rate limits, OSINT cache, threat feeds, and audit logs."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._conn: aiosqlite.Connection | None = None

    async def init(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA busy_timeout=5000;")
        await self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS rate_limits (
                bucket TEXT PRIMARY KEY,
                count INTEGER NOT NULL DEFAULT 0,
                reset_date TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cache (
                cache_key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_feed (
                url TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                source TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_threat_feed_host ON threat_feed(host);
            CREATE INDEX IF NOT EXISTS idx_threat_feed_source ON threat_feed(source);

            CREATE TABLE IF NOT EXISTS audit_log (
                job_id TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                sender_hash TEXT NOT NULL,
                verdict TEXT,
                risk_score INTEGER,
                status TEXT NOT NULL,
                processing_ms INTEGER DEFAULT 0
            );
            """
        )
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Storage.init() must be called before use.")
        return self._conn

    @staticmethod
    def _today_utc() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    async def check_and_increment_quota(
        self, sender_hash: str, max_per_sender: int, max_global: int
    ) -> tuple[bool, str]:
        """Atomically check and increment daily global and per-sender quotas."""
        today = self._today_utc()
        global_bucket = "global:daily"
        sender_bucket = f"sender:{sender_hash}"

        await self.conn.execute("BEGIN IMMEDIATE")
        try:
            async def _get_count(bucket: str) -> int:
                async with self.conn.execute(
                    "SELECT count, reset_date FROM rate_limits WHERE bucket = ?",
                    (bucket,),
                ) as cur:
                    row = await cur.fetchone()
                    if row is None or row["reset_date"] != today:
                        return 0
                    return int(row["count"])

            global_count = await _get_count(global_bucket)
            if global_count >= max_global:
                await self.conn.execute("ROLLBACK")
                return False, "global_daily_quota_exceeded"

            sender_count = await _get_count(sender_bucket)
            if sender_count >= max_per_sender:
                await self.conn.execute("ROLLBACK")
                return False, "sender_daily_quota_exceeded"

            for bucket, new_count in (
                (global_bucket, global_count + 1),
                (sender_bucket, sender_count + 1),
            ):
                await self.conn.execute(
                    """
                    INSERT INTO rate_limits (bucket, count, reset_date)
                    VALUES (?, ?, ?)
                    ON CONFLICT(bucket) DO UPDATE SET count = excluded.count, reset_date = excluded.reset_date
                    """,
                    (bucket, new_count, today),
                )

            await self.conn.commit()
            return True, "ok"
        except Exception:
            await self.conn.execute("ROLLBACK")
            raise

    async def get_cache(self, key: str) -> Any | None:
        now = int(time.time())
        async with self.conn.execute(
            "SELECT value_json, expires_at FROM cache WHERE cache_key = ?", (key,)
        ) as cur:
            row = await cur.fetchone()
            if row is None:
                return None
            if int(row["expires_at"]) <= now:
                await self.conn.execute("DELETE FROM cache WHERE cache_key = ?", (key,))
                await self.conn.commit()
                return None
            return json.loads(row["value_json"])

    async def set_cache(self, key: str, value: Any, ttl_seconds: int) -> None:
        expires_at = int(time.time()) + ttl_seconds
        payload = json.dumps(value)
        await self.conn.execute(
            """
            INSERT INTO cache (cache_key, value_json, expires_at)
            VALUES (?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET value_json = excluded.value_json, expires_at = excluded.expires_at
            """,
            (key, payload, expires_at),
        )
        await self.conn.commit()

    async def replace_feed(self, source: str, entries: list[tuple[str, str]]) -> int:
        """Replace all feed rows for a given source with (normalized_url, host) pairs."""
        now = int(time.time())
        await self.conn.execute("BEGIN IMMEDIATE")
        try:
            await self.conn.execute("DELETE FROM threat_feed WHERE source = ?", (source,))
            await self.conn.executemany(
                """
                INSERT OR REPLACE INTO threat_feed (url, host, source, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                [(url, host, source, now) for url, host in entries],
            )
            await self.conn.commit()
            return len(entries)
        except Exception:
            await self.conn.execute("ROLLBACK")
            raise

    async def lookup_threat_feed(self, normalized_url: str, host: str) -> list[str]:
        """Return feed source names matching exact URL or exact host."""
        sources: list[str] = []
        async with self.conn.execute(
            "SELECT DISTINCT source FROM threat_feed WHERE url = ? OR host = ?",
            (normalized_url, host.lower()),
        ) as cur:
            async for row in cur:
                sources.append(str(row["source"]))
        return sources

    async def log_job(
        self,
        job_id: str,
        sender_hash: str,
        status: str,
        verdict: str | None = None,
        risk_score: int | None = None,
        processing_ms: int = 0,
    ) -> None:
        now = int(time.time())
        await self.conn.execute(
            """
            INSERT INTO audit_log (job_id, created_at, sender_hash, verdict, risk_score, status, processing_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                verdict = excluded.verdict,
                risk_score = excluded.risk_score,
                status = excluded.status,
                processing_ms = excluded.processing_ms
            """,
            (job_id, now, sender_hash, verdict, risk_score, status, processing_ms),
        )
        await self.conn.commit()

    async def get_public_stats(self) -> dict[str, int]:
        """Return anonymized completion counts grouped by verdict for the public landing page."""
        stats = {
            "total_analyzed": 0,
            "high_risk": 0,
            "suspicious": 0,
            "likely_safe": 0,
        }
        async with self.conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM audit_log WHERE status = 'completed' GROUP BY verdict"
        ) as cur:
            async for row in cur:
                verdict = str(row["verdict"] or "").upper()
                cnt = int(row["cnt"])
                stats["total_analyzed"] += cnt
                if verdict == "HIGH_RISK":
                    stats["high_risk"] = cnt
                elif verdict == "SUSPICIOUS":
                    stats["suspicious"] = cnt
                elif verdict == "LIKELY_SAFE":
                    stats["likely_safe"] = cnt
        return stats

    async def cleanup_expired(self, audit_retention_days: int = 30) -> int:
        now = int(time.time())
        today = self._today_utc()
        cur = await self.conn.execute("DELETE FROM cache WHERE expires_at <= ?", (now,))
        deleted = cur.rowcount or 0
        await self.conn.execute("DELETE FROM rate_limits WHERE reset_date < ?", (today,))
        cutoff = now - (audit_retention_days * 86400)
        await self.conn.execute("DELETE FROM audit_log WHERE created_at < ?", (cutoff,))
        await self.conn.commit()
        return deleted
