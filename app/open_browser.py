from __future__ import annotations

import time
import urllib.request
import webbrowser

URL = "http://127.0.0.1:8000"
HEALTH_URL = f"{URL}/api/health"


def wait_and_open(timeout_seconds: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(HEALTH_URL, timeout=1.5) as resp:
                if resp.status == 200:
                    webbrowser.open(URL)
                    return
        except Exception:
            time.sleep(0.5)


if __name__ == "__main__":
    wait_and_open()
