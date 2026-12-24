"""Domain and email checks for a one-website order.

The target must be the domain the customer controls. A subdomain, an IP, a
public mailbox, or a shared hosting suffix is not that domain.
"""

from __future__ import annotations

import re

MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "msn.com", "yahoo.com", "yahoo.co.uk", "yahoo.co.jp", "ymail.com",
    "rocketmail.com", "aol.com", "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net", "mail.com",
    "zoho.com", "fastmail.com", "hey.com", "tutanota.com", "tuta.com",
    "qq.com", "163.com", "126.com", "outlook.co.uk", "hotmail.co.uk",
    "live.co.uk", "yandex.com", "yandex.ru", "mail.ru",
}

MULTI = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "com.br", "co.jp", "co.za", "com.mx", "co.kr", "com.sg",
    "com.hk", "co.in", "com.tr", "com.ar", "co.il",
}

# Apexes a customer cannot own as "their website".
SHARED = {
    "vercel.app", "now.sh", "github.io", "gitlab.io", "netlify.app",
    "pages.dev", "herokuapp.com", "wordpress.com", "wpcomstaging.com",
    "shopify.com", "myshopify.com", "web.app", "firebaseapp.com",
    "azurewebsites.net", "cloudfront.net", "amazonaws.com", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "workers.dev", "fly.dev",
    "railway.app", "onrender.com", "render.com", "supabase.co",
    "appspot.com", "blogspot.com", "webflow.io", "wixsite.com",
    "square.site", "godaddysites.com", "pinedalabs.org",
}

_LABEL = re.compile(r"^[a-z0-9-]+$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class DomainError(ValueError):
    pass


def _labels_ok(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not re.fullmatch(r"[a-z]{2,63}", tld):
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if not _LABEL.fullmatch(label):
            return False
    return True


def _is_mail(host: str) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in MAIL)


def normalize_domain(raw: str) -> str:
    """Return the registrable website domain, or raise DomainError."""
    original = (raw or "").strip()
    if not original:
        raise DomainError("Enter the domain you own.")
    if "@" in original:
        raise DomainError("Enter the domain only, such as acme.com. Email does not prove ownership.")
    host = original.lower()
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", host)
    host = re.split(r"[/?#\s]", host, maxsplit=1)[0]
    host = re.sub(r":\d+$", "", host)
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host:
        raise DomainError("Enter a domain like acme.com.")
    if _is_mail(host):
        raise DomainError(host + " is a public mailbox, not a site you can test. Enter a domain your company owns.")
    if ":" in host or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        raise DomainError("Enter a domain name. An IP address is not a target in this offer.")
    if host == "localhost" or host.endswith(".localhost"):
        raise DomainError("Enter a public domain your company owns.")
    if not _labels_ok(host):
        raise DomainError("Enter a domain like acme.com.")
    labels = host.split(".")
    last_two = ".".join(labels[-2:])
    if last_two in MULTI:
        if len(labels) != 3:
            raise DomainError("Enter the root domain you own, such as acme.co.uk, not a subdomain.")
    elif len(labels) != 2:
        raise DomainError("Enter the root domain you own, such as acme.com, not a subdomain.")
    if host in SHARED or last_two in SHARED:
        raise DomainError(host + " is a shared host. Enter a domain your company owns.")
    return host


def normalize_email(raw: str) -> str:
    email = (raw or "").strip().lower()
    if len(email) > 200 or not _EMAIL.fullmatch(email):
        raise DomainError("Enter the email address where the report should be sent.")
    return email


def looks_like_card(value: str) -> bool:
    digits = re.sub(r"\D", "", value or "")
    return 13 <= len(digits) <= 19


def normalize_signer(raw: str) -> str:
    name = " ".join((raw or "").split())
    if looks_like_card(name):
        raise DomainError("Enter your name. Do not enter a card number.")
    if len(name) < 2 or len(name) > 120:
        raise DomainError("Enter your name to sign the authorization.")
    return name
