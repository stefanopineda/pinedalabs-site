"""SQLite orders for one website at a time."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

PRICE_CENTS = 250_000
TIER = "self-serve"

STATUSES = {
    "verify", "verified", "authorized", "queued", "running", "delivered", "failed",
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Store:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS orders (
              id TEXT PRIMARY KEY,
              created_at TEXT NOT NULL,
              email TEXT NOT NULL,
              domain TEXT NOT NULL,
              signer TEXT,
              authorized_at TEXT,
              authorization_text TEXT,
              verify_token TEXT NOT NULL,
              verified_at TEXT,
              verify_method TEXT,
              paid_at TEXT,
              stripe_session TEXT,
              stripe_url TEXT,
              status TEXT NOT NULL,
              price_cents INTEGER NOT NULL,
              tier TEXT NOT NULL,
              company_id INTEGER,
              task_id INTEGER,
              task_status TEXT,
              goals_met INTEGER,
              goals_total INTEGER,
              report_text TEXT,
              error TEXT,
              retest_used INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _one(self, row) -> dict | None:
        return dict(row) if row is not None else None

    def insert(self, order: dict) -> None:
        cols = list(order)
        sql = f"INSERT INTO orders ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})"
        with self._lock:
            self._db.execute(sql, [order[c] for c in cols])
            self._db.commit()

    def get(self, order_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        return self._one(row)

    def open_for_domain(self, domain: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                """
                SELECT * FROM orders
                WHERE domain=? AND status NOT IN ('delivered','failed')
                ORDER BY created_at DESC LIMIT 1
                """,
                (domain,),
            ).fetchone()
        return self._one(row)

    def count_recent_for_email(self, email: str, since_iso: str) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) AS n FROM orders WHERE email=? AND created_at>=?",
                (email, since_iso),
            ).fetchone()
        return int(row["n"])

    def update(self, order_id: str, **fields) -> dict | None:
        if not fields:
            return self.get(order_id)
        sets = ",".join(f"{k}=?" for k in fields)
        with self._lock:
            cur = self._db.execute(
                f"UPDATE orders SET {sets} WHERE id=?",
                [*fields.values(), order_id],
            )
            self._db.commit()
            if cur.rowcount == 0:
                return None
            row = self._db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        return self._one(row)

    def next_queued(self) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM orders WHERE status='queued' ORDER BY paid_at, created_at LIMIT 1"
            ).fetchone()
        return self._one(row)

    def running(self) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM orders WHERE status='running' ORDER BY created_at LIMIT 1"
            ).fetchone()
        return self._one(row)

    def by_status(self, status: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM orders WHERE status=? ORDER BY created_at LIMIT 1",
                (status,),
            ).fetchone()
        return self._one(row)


def new_order(order_id: str, email: str, domain: str, verify_token: str) -> dict:
    return {
        "id": order_id,
        "created_at": _now(),
        "email": email,
        "domain": domain,
        "signer": None,
        "authorized_at": None,
        "authorization_text": None,
        "verify_token": verify_token,
        "verified_at": None,
        "verify_method": None,
        "paid_at": None,
        "stripe_session": None,
        "stripe_url": None,
        "status": "verify",
        "price_cents": PRICE_CENTS,
        "tier": TIER,
        "company_id": None,
        "task_id": None,
        "task_status": None,
        "goals_met": None,
        "goals_total": None,
        "report_text": None,
        "error": None,
        "retest_used": 0,
    }
