"""Send the finished report to the address on the order."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage


class Mailer:
    def __init__(self, host: str, port: int, user: str, password: str, sender: str, send=None):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.sender = sender
        self._send = send or self._smtp

    def enabled(self) -> bool:
        return bool(self.host and self.sender and self.user and self.password)

    def send_report(self, order: dict, report: str) -> None:
        if not self.enabled():
            raise RuntimeError("email is not configured")
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = order["email"]
        message["Subject"] = f"Web app test report for {order['domain']}"
        message.set_content(report)
        message.add_attachment(
            report.encode("utf-8"),
            maintype="text",
            subtype="plain",
            filename=f"{order['domain']}-report.txt",
        )
        self._send(message)

    def _smtp(self, message: EmailMessage) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=30) as smtp:
            smtp.starttls()
            smtp.login(self.user, self.password)
            smtp.send_message(message)
