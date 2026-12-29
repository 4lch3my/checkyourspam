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

            CREATE TABLE IF NOT EXISTS link_audit_log (
                job_id TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                ip_hash TEXT NOT NULL,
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

    async def check_and_increment_link_quota(
        self, ip_hash: str, max_per_ip: int, max_global: int
    ) -> tuple[bool, str]:
        """Atomically check and increment daily global and per-IP quotas for web link checks."""
        today = self._today_utc()
        global_bucket = "link:global:daily"
        ip_bucket = f"link:ip:{ip_hash}"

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
                return False, "link_global_daily_quota_exceeded"

            ip_count = await _get_count(ip_bucket)
            if ip_count >= max_per_ip:
                await self.conn.execute("ROLLBACK")
                return False, "link_ip_daily_quota_exceeded"

            for bucket, new_count in (
                (global_bucket, global_count + 1),
                (ip_bucket, ip_count + 1),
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

    async def check_and_increment_kasm_quota(
        self, ip_hash: str, max_per_ip: int, max_global: int
    ) -> tuple[bool, str]:
        """Atomically check and increment daily global and per-IP quotas for Kasm browser sessions."""
        today = self._today_utc()
        global_bucket = "kasm:global:daily"
        ip_bucket = f"kasm:ip:{ip_hash}"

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
                return False, "kasm_global_daily_quota_exceeded"

            ip_count = await _get_count(ip_bucket)
            if ip_count >= max_per_ip:
                await self.conn.execute("ROLLBACK")
                return False, "kasm_ip_daily_quota_exceeded"

            for bucket, new_count in (
                (global_bucket, global_count + 1),
                (ip_bucket, ip_count + 1),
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

    async def log_link_job(
        self,
        job_id: str,
        ip_hash: str,
        status: str,
        verdict: str | None = None,
        risk_score: int | None = None,
        processing_ms: int = 0,
    ) -> None:
        now = int(time.time())
        await self.conn.execute(
            """
            INSERT INTO link_audit_log (job_id, created_at, ip_hash, verdict, risk_score, status, processing_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                verdict = excluded.verdict,
                risk_score = excluded.risk_score,
                status = excluded.status,
                processing_ms = excluded.processing_ms
            """,
            (job_id, now, ip_hash, verdict, risk_score, status, processing_ms),
        )
        await self.conn.commit()

    async def get_daily_link_global_count(self) -> int:
        """Return today's UTC global web link check count."""
        today = self._today_utc()
        async with self.conn.execute(
            "SELECT count, reset_date FROM rate_limits WHERE bucket = ?",
            ("link:global:daily",),
        ) as cur:
            row = await cur.fetchone()
            if row is None or row["reset_date"] != today:
                return 0
            return int(row["count"])

    async def get_daily_link_summary_stats(self, hours: int = 24) -> dict[str, int]:
        """Return anonymized web link check counts for the health summary."""
        cutoff = int(time.time()) - (hours * 3600)
        summary: dict[str, int] = {
            "total_jobs": 0,
            "completed": 0,
            "failed": 0,
            "high_risk": 0,
            "suspicious": 0,
            "likely_safe": 0,
            "unique_ips": 0,
        }
        async with self.conn.execute(
            """
            SELECT
                COUNT(*) AS total_jobs,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed,
                SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
                SUM(CASE WHEN status = 'completed' AND UPPER(COALESCE(verdict, '')) = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk,
                SUM(CASE WHEN status = 'completed' AND UPPER(COALESCE(verdict, '')) = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
                SUM(CASE WHEN status = 'completed' AND UPPER(COALESCE(verdict, '')) = 'LIKELY_SAFE' THEN 1 ELSE 0 END) AS likely_safe,
                COUNT(DISTINCT ip_hash) AS unique_ips
            FROM link_audit_log
            WHERE created_at >= ?
            """,
            (cutoff,),
        ) as cur:
            row = await cur.fetchone()
            if row is not None:
                summary["total_jobs"] = int(row["total_jobs"] or 0)
                summary["completed"] = int(row["completed"] or 0)
                summary["failed"] = int(row["failed"] or 0)
                summary["high_risk"] = int(row["high_risk"] or 0)
                summary["suspicious"] = int(row["suspicious"] or 0)
                summary["likely_safe"] = int(row["likely_safe"] or 0)
                summary["unique_ips"] = int(row["unique_ips"] or 0)
        return summary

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

    async def get_link_public_stats(self) -> dict[str, int]:
        """Return anonymized web link completion counts grouped by verdict."""
        stats = {
            "total_analyzed": 0,
            "high_risk": 0,
            "suspicious": 0,
            "likely_safe": 0,
        }
        async with self.conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM link_audit_log WHERE status = 'completed' GROUP BY verdict"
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

    async def get_daily_global_count(self) -> int:
        """Return today's UTC global processed email count."""
        today = self._today_utc()
        async with self.conn.execute(
            "SELECT count, reset_date FROM rate_limits WHERE bucket = ?",
            ("global:daily",),
        ) as cur:
            row = await cur.fetchone()
            if row is None or row["reset_date"] != today:
                return 0
            return int(row["count"])

    async def get_daily_summary_stats(self, hours: int = 24) -> dict[str, Any]:
        """Return anonymized activity and threat-feed statistics for the health summary."""
        cutoff = int(time.time()) - (hours * 3600)
        summary: dict[str, Any] = {
            "window_hours": hours,
            "total_jobs": 0,
            "completed": 0,
            "failed": 0,
            "high_risk": 0,
            "suspicious": 0,
            "likely_safe": 0,
            "unique_senders": 0,
            "avg_processing_ms": 0,
            "feeds": {},
        }

        async with self.conn.execute(
            """
            SELECT
                COUNT(*) AS total_jobs,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed,
                SUM(CASE WHEN status IN ('failed', 'missing_spool') THEN 1 ELSE 0 END) AS failed,
                SUM(CASE WHEN status = 'completed' AND UPPER(COALESCE(verdict, '')) = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk,
                SUM(CASE WHEN status = 'completed' AND UPPER(COALESCE(verdict, '')) = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
                SUM(CASE WHEN status = 'completed' AND UPPER(COALESCE(verdict, '')) = 'LIKELY_SAFE' THEN 1 ELSE 0 END) AS likely_safe,
                COUNT(DISTINCT sender_hash) AS unique_senders,
                AVG(CASE WHEN status = 'completed' AND processing_ms > 0 THEN processing_ms END) AS avg_ms
            FROM audit_log
            WHERE created_at >= ?
            """,
            (cutoff,),
        ) as cur:
            row = await cur.fetchone()
            if row is not None:
                summary["total_jobs"] = int(row["total_jobs"] or 0)
                summary["completed"] = int(row["completed"] or 0)
                summary["failed"] = int(row["failed"] or 0)
                summary["high_risk"] = int(row["high_risk"] or 0)
                summary["suspicious"] = int(row["suspicious"] or 0)
                summary["likely_safe"] = int(row["likely_safe"] or 0)
                summary["unique_senders"] = int(row["unique_senders"] or 0)
                summary["avg_processing_ms"] = int(round(float(row["avg_ms"] or 0)))

        async with self.conn.execute(
            "SELECT source, COUNT(*) AS cnt, MAX(updated_at) AS last_updated FROM threat_feed GROUP BY source"
        ) as cur:
            async for row in cur:
                summary["feeds"][str(row["source"])] = {
                    "count": int(row["cnt"] or 0),
                    "updated_at": int(row["last_updated"] or 0),
                }

        return summary

    async def mark_alert_sent_once(self, alert_key: str, ttl_seconds: int = 90000) -> bool:
        """Atomically record an alert key if not already active; returns True only on first send."""
        now = int(time.time())
        expires_at = now + ttl_seconds
        await self.conn.execute("BEGIN IMMEDIATE")
        try:
            async with self.conn.execute(
                "SELECT expires_at FROM cache WHERE cache_key = ?",
                (alert_key,),
            ) as cur:
                row = await cur.fetchone()
                if row is not None and int(row["expires_at"]) > now:
                    await self.conn.execute("ROLLBACK")
                    return False

            await self.conn.execute(
                """
                INSERT INTO cache (cache_key, value_json, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET value_json = excluded.value_json, expires_at = excluded.expires_at
                """,
                (alert_key, "1", expires_at),
            )
            await self.conn.commit()
            return True
        except Exception:
            await self.conn.execute("ROLLBACK")
            raise

    async def cleanup_expired(self, audit_retention_days: int = 30) -> int:
        now = int(time.time())
        today = self._today_utc()
        cur = await self.conn.execute("DELETE FROM cache WHERE expires_at <= ?", (now,))
        deleted = cur.rowcount or 0
        await self.conn.execute("DELETE FROM rate_limits WHERE reset_date < ?", (today,))
        cutoff = now - (audit_retention_days * 86400)
        await self.conn.execute("DELETE FROM audit_log WHERE created_at < ?", (cutoff,))
        await self.conn.execute("DELETE FROM link_audit_log WHERE created_at < ?", (cutoff,))
        await self.conn.commit()
        return deleted
