"""Prove the customer controls the domain before any test traffic.

DNS TXT proves control of the name. A file on the site proves control of
that website. Either one is enough. The check is a single lookup or a single
GET of the well-known file. It does not crawl the site.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

DOH = "https://cloudflare-dns.com/dns-query"


class OwnershipCheck:
    def __init__(self, fetch=None, doh=None):
        self._fetch = fetch or _fetch_file
        self._doh = doh or _doh_txt

    def instructions(self, domain: str, token: str) -> dict:
        return {
            "txt_host": f"_pinedalabs-verify.{domain}",
            "txt_value": f"pinedalabs-verify={token}",
            "file_url": f"https://{domain}/.well-known/pinedalabs-verify.txt",
            "file_body": token,
        }

    def check(self, domain: str, token: str) -> str | None:
        """Return 'dns' or 'file' when the token is present, else None."""
        expected = f"pinedalabs-verify={token}"
        try:
            records = self._doh(f"_pinedalabs-verify.{domain}")
        except Exception:
            records = []
        for record in records:
            if expected in record.replace('"', ""):
                return "dns"
        url = f"https://{domain}/.well-known/pinedalabs-verify.txt"
        try:
            body = self._fetch(url, domain)
        except Exception:
            return None
        if body.strip() == token:
            return "file"
        return None


def _doh_txt(name: str) -> list[str]:
    url = DOH + "?" + urllib.parse.urlencode({"name": name, "type": "TXT"})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=8) as response:
        payload = json.load(response)
    out = []
    for answer in payload.get("Answer") or []:
        if answer.get("type") == 16 and isinstance(answer.get("data"), str):
            out.append(answer["data"])
    return out


def _fetch_file(url: str, domain: str) -> str:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(newurl, code, "redirect refused", headers, fp)

    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "PinedaLabs-Verify/1.0", "Accept": "text/plain"})
    with opener.open(req, timeout=10) as response:
        final = response.geturl()
        host = urllib.parse.urlparse(final).hostname or ""
        if host != domain and host != "www." + domain:
            raise RuntimeError("file host does not match the domain")
        return response.read(256).decode("utf-8", "replace")
