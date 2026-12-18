#!/usr/bin/env python3
"""Orbit long-poll relay (stdlib only).

Mac side submits jobs, notebook poller executes them against the local
gateway, results are fetched by polling. Every request is short-lived.
Auth: X-Relay-Token header must match RELAY_TOKEN env.
"""

import base64
import hmac
import json
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TOKEN = os.environ.get("RELAY_TOKEN", "")
PORT = int(os.environ.get("PORT", "7860"))
LIMIT = 25 * 1024 * 1024
TTL = 3600

jobs = {}
cond = threading.Condition()


def cleanup():
    now = time.time()
    for jid in [j for j, v in jobs.items() if now - v["created"] > TTL]:
        del jobs[jid]


def authed(handler):
    return bool(TOKEN) and hmac.compare_digest(
        handler.headers.get("X-Relay-Token", ""), TOKEN
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send_json(self, code, obj=None):
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > LIMIT:
            self.send_json(413, {"error": "too large"})
            return None
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/healthz":
            with cond:
                return self.send_json(200, {"ok": True, "jobs": len(jobs)})
        if not authed(self):
            return self.send_json(401, {"error": "bad token"})
        if u.path == "/poll":
            try:
                wait = min(25, max(0, int(parse_qs(u.query).get("wait", ["20"])[0])))
            except ValueError:
                wait = 20
            deadline = time.time() + wait
            with cond:
                cleanup()
                while True:
                    for job in jobs.values():
                        if job["state"] == "pending":
                            job["state"] = "running"
                            return self.send_json(200, {
                                "id": job["id"], "method": job["method"],
                                "path": job["path"], "headers": job["headers"],
                                "body_b64": job["body_b64"],
                            })
                    left = deadline - time.time()
                    if left <= 0:
                        return self.send_json(204)
                    cond.wait(left)
        if u.path.startswith("/jobs/"):
            with cond:
                job = jobs.get(u.path[6:])
                if not job:
                    return self.send_json(404, {"error": "unknown job"})
                return self.send_json(200, {"state": job["state"], "result": job.get("result")})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if not authed(self):
            return self.send_json(401, {"error": "bad token"})
        raw = self.read_body()
        if raw is None:
            return
        if u.path == "/jobs":
            try:
                data = json.loads(raw)
                job = {
                    "id": uuid.uuid4().hex,
                    "method": str(data["method"]).upper(),
                    "path": str(data["path"]),
                    "headers": dict(data.get("headers") or {}),
                    "body_b64": data.get("body_b64") or "",
                    "state": "pending",
                    "created": time.time(),
                    "result": None,
                }
            except Exception:
                return self.send_json(400, {"error": "bad job"})
            with cond:
                cleanup()
                jobs[job["id"]] = job
                cond.notify_all()
            return self.send_json(202, {"id": job["id"]})
        if u.path.startswith("/jobs/") and u.path.endswith("/result"):
            jid = u.path[6:-7]
            try:
                result = json.loads(raw)
                status = int(result["status"])
                body_b64 = result.get("body_b64") or ""
                base64.b64decode(body_b64, validate=True)
            except Exception:
                return self.send_json(400, {"error": "bad result"})
            with cond:
                job = jobs.get(jid)
                if not job:
                    return self.send_json(404, {"error": "unknown job"})
                job["state"] = "done"
                job["result"] = {
                    "status": status,
                    "headers": dict(result.get("headers") or {}),
                    "body_b64": body_b64,
                }
                cond.notify_all()
            return self.send_json(200, {"ok": True})
        return self.send_json(404, {"error": "not found"})


if __name__ == "__main__":
    print(f"orbit-relay on :{PORT}, token set: {bool(TOKEN)}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
