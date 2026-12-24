"""Customer report. Plain findings only. No request transcripts."""

from __future__ import annotations

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def render_report(order: dict, task: dict | None, findings: list[dict]) -> str:
    domain = order["domain"]
    status = (task or {}).get("status") or order.get("task_status") or "not started"
    goals_met = (task or {}).get("goals_met")
    goals_total = (task or {}).get("goals_total")
    if goals_met is None:
        goals_met = order.get("goals_met")
    if goals_total is None:
        goals_total = order.get("goals_total")
    lines = [
        "Pineda Labs LLC",
        "Self-serve web app test",
        "",
        f"Domain: {domain}",
        f"Ordered by: {order.get('signer') or 'the verified owner'}",
        f"Report email: {order['email']}",
        f"Offer: self-serve, one website, ${order['price_cents'] / 100:,.0f}",
        f"Run status: {status}",
        "",
        "Scope",
        f"This test covered the public website at https://{domain}/ and www.{domain},",
        "including the primary web app on that domain. It did not cover other hostnames,",
        "internal networks, cloud accounts, mobile apps, or AI features.",
        "Third-party hosts (payment, analytics, CDN, and database providers) were out of scope.",
        "",
        "Authorization",
        "The test ran only after the domain was verified and the authorization below was signed.",
        order.get("authorization_text") or "",
        "",
        "Findings",
    ]
    rows = [_finding_row(item) for item in findings if isinstance(item, dict)]
    rows.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 9))
    if not rows:
        lines.append("No findings were recorded for this run.")
    else:
        for item in rows:
            lines.append(
                f"- {item['severity'].title()}. {item['name']} ({item['vulnclass']}). "
                f"Verification: {item['verification']}. {item['summary']}"
            )
    lines.extend([
        "",
        "Coverage",
        f"Goals closed: {goals_met if goals_met is not None else 'unknown'} of {goals_total if goals_total is not None else 'unknown'}.",
        "A goal that is still open was not finished. That is unfinished work, not a pass.",
        "",
        "What this is",
        "This is an automated test run by Pineda Labs LLC for the person who verified the domain.",
        "It is not a human-reviewed pentest, a certification, or a SOC 2 opinion.",
        "Captured evidence stays available for this engagement and is deleted within 30 days",
        "after the report, or sooner on request to stefano@pinedalabs.org.",
        "",
        "Retest",
        "This offer includes one retest of the same domain."
        if not order.get("retest_used")
        else "The included retest has been used.",
        "",
        "Refunds",
        "If the test cannot start because ownership verification fails or the target is outside",
        "this scope, the fee is refunded. When this report is delivered, the fee is earned.",
    ])
    return "\n".join(lines).rstrip() + "\n"


def _finding_row(item: dict) -> dict:
    severity = str(item.get("severity") or "info").lower()
    if severity not in SEVERITY_ORDER:
        severity = "info"
    name = _clip(item.get("name") or item.get("vulnclass") or "Finding", 180)
    summary = _clip(item.get("summary") or "", 800)
    verification = _clip(item.get("verification_status") or item.get("status") or "recorded", 40)
    vulnclass = _clip(item.get("vulnclass") or "unspecified", 80)
    return {
        "severity": severity,
        "name": name,
        "summary": summary,
        "verification": verification,
        "vulnclass": vulnclass,
    }


def _clip(value, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"
