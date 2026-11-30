"""Start the CyberPulse website.

    python server.py            -> http://localhost:8000
    python server.py --port 9000
"""
from __future__ import annotations

import argparse
import webbrowser
from threading import Timer

import uvicorn

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    url = f"http://localhost:{args.port}"
    print(f"CyberPulse is running at {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        Timer(1.5, lambda: webbrowser.open(url)).start()
    uvicorn.run("cyberpulse.api:app", host="127.0.0.1", port=args.port, log_level="warning")
