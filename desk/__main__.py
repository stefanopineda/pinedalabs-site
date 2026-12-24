"""Run the desk and the one-at-a-time worker."""

from __future__ import annotations

import os
import threading
from pathlib import Path

from desk.app import Desk, serve, worker_loop
from desk.engine import Engine
from desk.mailer import Mailer
from desk.ownership import OwnershipCheck
from desk.store import Store


def _env_file(path: str) -> None:
    file = Path(path)
    if not file.exists():
        return
    for line in file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _password(env_name: str, file_name: str) -> str:
    if os.environ.get(env_name):
        return os.environ[env_name]
    path = os.environ.get(file_name, "")
    if path and Path(path).exists():
        return Path(path).read_text().strip()
    return ""


def main() -> None:
    _env_file(os.environ.get("DESK_ENV", str(Path.home() / ".config/pinedalabs/desk.env")))
    db = os.environ.get("DESK_DB", str(Path.home() / ".local/share/pinedatex-desk/desk.sqlite"))
    store = Store(db)
    mailer = Mailer(
        host=os.environ.get("SMTP_HOST", "smtp.gmail.com"),
        port=int(os.environ.get("SMTP_PORT", "587")),
        user=os.environ.get("SMTP_USER", ""),
        password=_password("SMTP_PASSWORD", "SMTP_PASSWORD_FILE"),
        sender=os.environ.get("SMTP_FROM", ""),
    )
    desk = Desk(
        store=store,
        checker=OwnershipCheck(),
        engine=Engine(
            base=os.environ.get("ARTEX_BASE", "http://127.0.0.1:8787"),
            token_file=os.environ.get("ARTEX_TOKEN_FILE", str(Path.home() / ".artex-login.json")),
            intel=os.environ.get("ARTEX_INTEL", str(Path.home() / "artex-intel/artex_intel.py")),
        ),
        mailer=mailer,
        stripe_secret=os.environ.get("STRIPE_SECRET_KEY", ""),
        stripe_webhook=os.environ.get("STRIPE_WEBHOOK_SECRET", ""),
        public_origin=os.environ.get("DESK_PUBLIC_ORIGIN", "https://pinedalabs.org"),
    )
    bind = os.environ.get("DESK_BIND", "127.0.0.1")
    port = int(os.environ.get("DESK_PORT", "8791"))
    server = serve(desk, bind, port)
    stop = threading.Event()
    thread = threading.Thread(target=worker_loop, args=(desk, stop), daemon=True)
    thread.start()
    print(
        f"pinedatex-desk listening on {bind}:{port} "
        f"stripe={'yes' if desk.stripe_secret else 'no'} "
        f"mail={'yes' if mailer.enabled() else 'no'}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.shutdown()
        store.close()


if __name__ == "__main__":
    main()
