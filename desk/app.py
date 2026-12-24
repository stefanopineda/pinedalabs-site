"""One-website order desk.

A job starts only after the domain is verified, the owner signs, and Stripe
marks the $2,500 payment paid. One ARTEX task runs at a time.
"""

from __future__ import annotations

import json
import secrets
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from desk.domain import DomainError, normalize_domain, normalize_email, normalize_signer
from desk.engine import EngineError
from desk.mailer import Mailer
from desk.ownership import OwnershipCheck
from desk.report import render_report
from desk.store import PRICE_CENTS, Store, new_order
from desk.stripe_pay import StripeError, create_session, parse_event


def authorization_text(domain: str, signer: str) -> str:
    return (
        f"I, {signer}, am authorized to permit testing of {domain}. "
        f"I authorize Pineda Labs LLC to run an automated test of the public website "
        f"at {domain} and www.{domain} for 14 days from the start of the test. "
        "The test does not include other hostnames, internal networks, cloud accounts, "
        "mobile apps, or AI features. The offer is the self-serve web app test ($2,500) "
        "and includes one retest of the same domain."
    )


def public_order(order: dict, checker: OwnershipCheck) -> dict:
    body = {
        "id": order["id"],
        "status": order["status"],
        "domain": order["domain"],
        "email": order["email"],
        "tier": order["tier"],
        "price_cents": order["price_cents"],
        "price_text": "$2,500",
        "verified": bool(order.get("verified_at")),
        "authorized": bool(order.get("authorized_at")),
        "paid": bool(order.get("paid_at")),
        "signer": order.get("signer") or "",
        "task_status": order.get("task_status") or "",
        "goals_met": order.get("goals_met"),
        "goals_total": order.get("goals_total"),
        "report_ready": bool(order.get("report_text")),
        "retest_available": order.get("status") == "delivered" and not order.get("retest_used"),
        "error": order.get("error") or "",
    }
    if not order.get("verified_at"):
        body.update(checker.instructions(order["domain"], order["verify_token"]))
    return body


class Desk:
    def __init__(self, store: Store, checker: OwnershipCheck, engine, mailer: Mailer, stripe_secret: str, stripe_webhook: str, public_origin: str):
        self.store = store
        self.checker = checker
        self.engine = engine
        self.mailer = mailer
        self.stripe_secret = stripe_secret
        self.stripe_webhook = stripe_webhook
        self.public_origin = public_origin

    def create_order(self, email_raw: str, domain_raw: str) -> tuple[int, dict]:
        try:
            email = normalize_email(email_raw)
            domain = normalize_domain(domain_raw)
        except DomainError as exc:
            return 400, {"error": str(exc)}
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
        if self.store.count_recent_for_email(email, since) >= 5:
            return 429, {"error": "Too many orders for this email today."}
        existing = self.store.open_for_domain(domain)
        if existing:
            if existing["email"] != email:
                return 409, {"error": "That domain already has an open order."}
            return 200, public_order(existing, self.checker)
        order = new_order(secrets.token_urlsafe(24), email, domain, secrets.token_urlsafe(24))
        self.store.insert(order)
        return 201, public_order(order, self.checker)

    def show(self, order_id: str) -> tuple[int, dict]:
        order = self.store.get(order_id)
        if not order:
            return 404, {"error": "Order not found."}
        return 200, public_order(order, self.checker)

    def verify(self, order_id: str) -> tuple[int, dict]:
        order = self.store.get(order_id)
        if not order:
            return 404, {"error": "Order not found."}
        if order.get("verified_at"):
            return 200, public_order(order, self.checker)
        method = self.checker.check(order["domain"], order["verify_token"])
        if not method:
            return 400, {"error": "The verification record is not visible yet. Add the DNS TXT record or the file, then check again."}
        updated = self.store.update(
            order_id,
            verified_at=_now(),
            verify_method=method,
            status="verified" if order["status"] == "verify" else order["status"],
            error=None,
        )
        return 200, public_order(updated, self.checker)

    def authorize(self, order_id: str, signer_raw: str, accepted: bool) -> tuple[int, dict]:
        order = self.store.get(order_id)
        if not order:
            return 404, {"error": "Order not found."}
        if not order.get("verified_at"):
            return 400, {"error": "Verify ownership before signing."}
        if not accepted:
            return 400, {"error": "Check the authorization. It names the domain and the limits."}
        try:
            signer = normalize_signer(signer_raw)
        except DomainError as exc:
            return 400, {"error": str(exc)}
        text = authorization_text(order["domain"], signer)
        status = order["status"]
        if status == "verified":
            status = "authorized"
        updated = self.store.update(
            order_id,
            signer=signer,
            authorized_at=_now(),
            authorization_text=text,
            status=status,
        )
        return 200, public_order(updated, self.checker)

    def checkout(self, order_id: str) -> tuple[int, dict]:
        order = self.store.get(order_id)
        if not order:
            return 404, {"error": "Order not found."}
        if not order.get("verified_at") or not order.get("authorized_at"):
            return 400, {"error": "Verify the domain and sign the authorization before payment."}
        if order.get("paid_at"):
            return 200, {"url": "", "paid": True}
        if order.get("stripe_url"):
            return 200, {"url": order["stripe_url"], "paid": False}
        try:
            session = create_session(self.stripe_secret, order, self.public_origin)
        except StripeError as exc:
            return 503, {"error": str(exc)}
        self.store.update(order_id, stripe_session=session["id"], stripe_url=session["url"])
        return 200, {"url": session["url"], "paid": False}

    def webhook(self, payload: bytes, signature: str) -> tuple[int, dict]:
        try:
            event = parse_event(payload, signature, self.stripe_webhook)
        except StripeError as exc:
            return 400, {"error": str(exc)}
        if event.get("type") != "checkout.session.completed":
            return 200, {"ok": True}
        obj = (event.get("data") or {}).get("object") or {}
        order_id = (obj.get("metadata") or {}).get("order_id") or obj.get("client_reference_id")
        order = self.store.get(order_id) if order_id else None
        if not order:
            return 200, {"ok": True, "missing": True}
        if order.get("paid_at"):
            return 200, {"ok": True}
        if obj.get("payment_status") != "paid" or obj.get("amount_total") != PRICE_CENTS:
            self.store.update(order["id"], error="Payment amount did not match the $2,500 offer.")
            return 200, {"ok": True}
        if not order.get("verified_at") or not order.get("authorized_at"):
            self.store.update(order["id"], error="Payment arrived before ownership and authorization. The test was not queued.")
            return 200, {"ok": True}
        self.store.update(order["id"], paid_at=_now(), status="queued", error=None)
        return 200, {"ok": True}

    def retest(self, order_id: str) -> tuple[int, dict]:
        order = self.store.get(order_id)
        if not order:
            return 404, {"error": "Order not found."}
        if order.get("status") != "delivered" or order.get("retest_used"):
            return 400, {"error": "The included retest is not available on this order."}
        if not self.checker.check(order["domain"], order["verify_token"]):
            return 400, {"error": "Put the verification record back before the retest."}
        updated = self.store.update(
            order_id,
            status="queued",
            retest_used=1,
            task_id=None,
            task_status=None,
            report_text=None,
            error=None,
        )
        return 200, public_order(updated, self.checker)

    def report(self, order_id: str) -> tuple[int, str]:
        order = self.store.get(order_id)
        if not order or not order.get("report_text"):
            return 404, "Report is not ready."
        return 200, order["report_text"]

    def tick(self) -> None:
        running = self.store.running()
        if running:
            self._refresh(running)
            return
        starting = self.store.by_status("starting")
        if starting:
            self.store.update(starting["id"], error="The test start was interrupted. It is held so a second test is not opened.")
            return
        order = self.store.next_queued()
        if not order:
            return
        try:
            if not self.engine.idle():
                self.store.update(order["id"], error="Another test is still running. This one is queued.")
                return
        except EngineError as exc:
            self.store.update(order["id"], error="The test engine is not reachable yet. This order stays queued.")
            _log(f"idle check failed for {order['id']}: {exc}")
            return
        if not self.checker.check(order["domain"], order["verify_token"]):
            self._fail(order, "Ownership proof was no longer present, so the test did not start. The fee can be refunded.")
            return
        self.store.update(order["id"], status="starting", error=None)
        try:
            started = self.engine.start(order)
        except Exception as exc:
            _log(f"start failed for {order['id']}: {exc}")
            self._fail(order, "The test could not be started. The fee can be refunded.")
            return
        self.store.update(
            order["id"],
            status="running",
            company_id=started["company_id"],
            task_id=started["task_id"],
            task_status="running",
            error=None,
        )

    def _refresh(self, order: dict) -> None:
        try:
            snap = self.engine.snapshot(int(order["task_id"]))
        except EngineError as exc:
            self.store.update(order["id"], error="Waiting to read the test status.")
            _log(f"snapshot failed for {order['id']}: {exc}")
            return
        status = snap.get("status") or ""
        self.store.update(
            order["id"],
            task_status=status,
            goals_met=snap.get("goals_met"),
            goals_total=snap.get("goals_total"),
            error=None,
        )
        if status not in ("done", "timeout", "failed"):
            return
        fresh = self.store.get(order["id"])
        report = render_report(fresh, snap, snap.get("findings") or [])
        self.store.update(order["id"], report_text=report, status="delivered", task_status=status, error=None)
        self._mail(self.store.get(order["id"]), report)

    def _fail(self, order: dict, message: str) -> None:
        report = render_report({**order, "task_status": "not started"}, {"status": "not started"}, [])
        report = message + "\n\n" + report
        self.store.update(order["id"], status="failed", error=message, report_text=report, task_status="not started")
        self._mail(self.store.get(order["id"]), report)

    def _mail(self, order: dict, report: str) -> None:
        try:
            self.mailer.send_report(order, report)
        except Exception as exc:
            self.store.update(order["id"], error="The report is ready here. Email delivery did not succeed.")
            _log(f"mail failed for {order['id']}: {exc}")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _log(message: str) -> None:
    print(message, flush=True)


class Handler(BaseHTTPRequestHandler):
    desk: Desk
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._json(200, {"ok": True, "service": "pinedatex-desk"})
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[:2] == ["v1", "orders"]:
            status, body = self.desk.show(parts[2])
            self._json(status, body)
            return
        if len(parts) == 4 and parts[:2] == ["v1", "orders"] and parts[3] == "report":
            status, body = self.desk.report(parts[2])
            if status != 200:
                self._json(status, {"error": body})
                return
            data = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self._json(404, {"error": "Not found."})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        raw = self._body()
        if path == "/v1/stripe/webhook":
            status, body = self.desk.webhook(raw, self.headers.get("Stripe-Signature", ""))
            self._json(status, body)
            return
        try:
            payload = json.loads(raw.decode("utf-8") or "{}") if raw else {}
        except json.JSONDecodeError:
            self._json(400, {"error": "Send JSON."})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "Send a JSON object."})
            return
        if path == "/v1/orders":
            status, body = self.desk.create_order(payload.get("email", ""), payload.get("domain", ""))
            self._json(status, body)
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 4 and parts[:2] == ["v1", "orders"]:
            order_id, action = parts[2], parts[3]
            if action == "verify":
                status, body = self.desk.verify(order_id)
            elif action == "authorize":
                status, body = self.desk.authorize(order_id, payload.get("signer", ""), bool(payload.get("accepted")))
            elif action == "checkout":
                status, body = self.desk.checkout(order_id)
            elif action == "retest":
                status, body = self.desk.retest(order_id)
            else:
                status, body = 404, {"error": "Not found."}
            self._json(status, body)
            return
        self._json(404, {"error": "Not found."})

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 100_000:
            return b""
        return self.rfile.read(length) if length else b""

    def _json(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(desk: Desk, bind: str, port: int) -> ThreadingHTTPServer:
    Handler.desk = desk
    server = ThreadingHTTPServer((bind, port), Handler)
    return server


def worker_loop(desk: Desk, stop, interval: float = 15) -> None:
    while not stop.is_set():
        try:
            desk.tick()
        except Exception:
            _log(traceback.format_exc(limit=4))
        stop.wait(interval)
