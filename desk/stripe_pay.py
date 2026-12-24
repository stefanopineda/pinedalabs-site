"""Stripe Checkout for the single $2,500 website test."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request

PRICE_CENTS = 250_000


class StripeError(RuntimeError):
    pass


def create_session(secret: str, order: dict, public_origin: str) -> dict:
    if not secret:
        raise StripeError("Card checkout is not configured.")
    origin = public_origin.rstrip("/")
    success = f"{origin}/pentest?order={urllib.parse.quote(order['id'])}&step=report&paid=1"
    cancel = f"{origin}/pentest?order={urllib.parse.quote(order['id'])}&step=checkout"
    form = {
        "mode": "payment",
        "customer_email": order["email"],
        "success_url": success,
        "cancel_url": cancel,
        "client_reference_id": order["id"],
        "metadata[order_id]": order["id"],
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "usd",
        "line_items[0][price_data][unit_amount]": str(PRICE_CENTS),
        "line_items[0][price_data][product_data][name]": f"Web app test for {order['domain']}",
        "line_items[0][price_data][product_data][description]": "One website. Automated test, report, and one retest.",
    }
    body = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(
        "https://api.stripe.com/v1/checkout/sessions",
        data=body,
        headers={
            "Authorization": "Bearer " + secret,
            "Content-Type": "application/x-www-form-urlencoded",
            "Idempotency-Key": "checkout-" + order["id"],
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            payload = json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise StripeError("Stripe refused the checkout.") from exc
    url = payload.get("url")
    session_id = payload.get("id")
    if not url or not session_id:
        raise StripeError("Stripe did not return a checkout URL.")
    return {"id": session_id, "url": url}


def parse_event(payload: bytes, signature: str, secret: str, now: float | None = None) -> dict:
    if not secret:
        raise StripeError("Stripe webhook secret is not configured.")
    timestamp = None
    signatures = []
    for part in (signature or "").split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            timestamp = value
        elif key == "v1":
            signatures.append(value)
    if not timestamp or not signatures:
        raise StripeError("Missing Stripe signature.")
    try:
        stamp = int(timestamp)
    except ValueError as exc:
        raise StripeError("Bad Stripe signature timestamp.") from exc
    current = time.time() if now is None else now
    if abs(current - stamp) > 300:
        raise StripeError("Stale Stripe signature.")
    signed = timestamp.encode() + b"." + payload
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, item) for item in signatures):
        raise StripeError("Stripe signature does not match.")
    try:
        event = json.loads(payload.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise StripeError("Stripe payload is not JSON.") from exc
    if not isinstance(event, dict):
        raise StripeError("Stripe payload is not an event.")
    return event
