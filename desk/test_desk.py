"""State machine for a one-website order. No network."""

from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from desk.app import Desk, serve
from desk.domain import DomainError, normalize_domain
from desk.mailer import Mailer
from desk.ownership import OwnershipCheck
from desk.report import render_report
from desk.store import Store
from desk.stripe_pay import parse_event


class DomainTests(unittest.TestCase):
    def test_accepts_root_and_www(self):
        self.assertEqual(normalize_domain("https://www.Acme-Co.com/path"), "acme-co.com")
        self.assertEqual(normalize_domain("acme.co.uk"), "acme.co.uk")

    def test_rejects_subdomain_mail_ip_and_shared(self):
        for raw in ("blog.acme.com", "gmail.com", "user@acme.com", "http://1.2.3.4", "foo.vercel.app", "vercel.app"):
            with self.assertRaises(DomainError):
                normalize_domain(raw)


class OrderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(str(Path(self.tmp.name) / "desk.sqlite"))
        self.proofs = {}
        self.sent = []
        self.started = []
        self.snapshots = {}
        self.idle = True

        def check(domain, token):
            return self.proofs.get(domain)

        checker = OwnershipCheck(fetch=lambda url, domain: "", doh=lambda name: [])
        checker.check = check  # type: ignore[method-assign]
        self.checker = checker

        class Engine:
            def idle(_self, own_task=None):
                return self.idle

            def start(_self, order):
                self.started.append(order["domain"])
                return {"company_id": 9, "task_id": 50}

            def snapshot(_self, task_id):
                return self.snapshots.get(task_id, {"status": "running", "goals_met": 0, "goals_total": 5, "findings": []})

        self.desk = Desk(
            store=self.store,
            checker=checker,
            engine=Engine(),
            mailer=Mailer("smtp", 587, "u", "p", "Pineda Labs <stefano@pinedalabs.org>", send=self.sent.append),
            stripe_secret="sk_test_x",
            stripe_webhook="whsec_test",
            public_origin="https://pinedalabs.org",
        )

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _order(self):
        status, body = self.desk.create_order("owner@acme.com", "www.acme.com")
        self.assertEqual(status, 201)
        self.assertIn("txt_value", body)
        self.assertNotIn("verify_token", body)
        return body

    def test_payment_gates_the_test(self):
        order = self._order()
        status, _ = self.desk.checkout(order["id"])
        self.assertEqual(status, 400)
        self.proofs["acme.com"] = "dns"
        self.assertEqual(self.desk.verify(order["id"])[0], 200)
        hidden = self.desk.show(order["id"])[1]
        self.assertNotIn("txt_value", hidden)
        self.assertEqual(self.desk.authorize(order["id"], "Ada Lovelace", True)[0], 200)
        self.desk.tick()
        self.assertEqual(self.started, [])

    def test_paid_verified_order_runs_and_reports(self):
        order = self._order()
        self.proofs["acme.com"] = "file"
        self.desk.verify(order["id"])
        self.desk.authorize(order["id"], "Ada Lovelace", True)
        self._pay(order["id"])
        self.desk.tick()
        self.assertEqual(self.started, ["acme.com"])
        stored = self.store.get(order["id"])
        self.assertEqual(stored["status"], "running")
        self.assertEqual(stored["company_id"], 9)
        self.snapshots[50] = {
            "status": "done",
            "goals_met": 4,
            "goals_total": 5,
            "findings": [{
                "severity": "low",
                "name": "Public configuration",
                "vulnclass": "Information Disclosure",
                "summary": "A public file named an internal hostname.",
                "verification_status": "pending",
            }],
        }
        self.desk.tick()
        done = self.store.get(order["id"])
        self.assertEqual(done["status"], "delivered")
        self.assertIn("Public configuration", done["report_text"])
        self.assertNotIn("curl ", done["report_text"])
        self.assertEqual(len(self.sent), 1)
        self.assertIn("acme.com", self.sent[0]["Subject"])

    def test_wrong_amount_does_not_queue(self):
        order = self._order()
        self.proofs["acme.com"] = "dns"
        self.desk.verify(order["id"])
        self.desk.authorize(order["id"], "Ada Lovelace", True)
        payload = json.dumps({
            "type": "checkout.session.completed",
            "data": {"object": {
                "metadata": {"order_id": order["id"]},
                "payment_status": "paid",
                "amount_total": 100,
            }},
        }).encode()
        status, _ = self.desk.webhook(payload, _sign(payload, "whsec_test"))
        self.assertEqual(status, 200)
        self.assertNotEqual(self.store.get(order["id"])["status"], "queued")

    def test_second_email_cannot_take_an_open_domain(self):
        self._order()
        status, body = self.desk.create_order("other@acme.com", "acme.com")
        self.assertEqual(status, 409)
        self.assertNotIn("owner@", json.dumps(body))

    def test_report_shape(self):
        text = render_report(
            {"domain": "acme.com", "email": "a@acme.com", "signer": "Ada", "price_cents": 250000,
             "authorization_text": "signed", "retest_used": 0},
            {"status": "timeout", "goals_met": 1, "goals_total": 5},
            [],
        )
        self.assertIn("unfinished", text.lower())
        self.assertIn("not a human-reviewed", text)

    def _pay(self, order_id):
        payload = json.dumps({
            "type": "checkout.session.completed",
            "data": {"object": {
                "metadata": {"order_id": order_id},
                "payment_status": "paid",
                "amount_total": 250000,
            }},
        }).encode()
        status, _ = self.desk.webhook(payload, _sign(payload, "whsec_test"))
        self.assertEqual(status, 200)


def _sign(payload: bytes, secret: str, stamp: int | None = None) -> str:
    if stamp is None:
        stamp = int(time.time())
    signed = str(stamp).encode() + b"." + payload
    digest = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return f"t={stamp},v1={digest}"


class HttpTests(unittest.TestCase):
    def test_health(self):
        tmp = tempfile.TemporaryDirectory()
        store = Store(str(Path(tmp.name) / "desk.sqlite"))
        desk = Desk(store, OwnershipCheck(fetch=lambda *a: "", doh=lambda *a: []), object(),
                    Mailer("", 0, "", "", ""), "", "", "http://localhost")
        server = serve(desk, "127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as response:
                self.assertEqual(json.load(response)["ok"], True)
        finally:
            server.shutdown()
            store.close()
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
