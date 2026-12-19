"""Token-gated, single-process mailbox for short HTTPS exchanges."""
import base64
import hmac
import json
import os
import select
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = os.environ.get("RELAY_TOKEN", "")
PORT = int(os.environ.get("PORT", "7860"))
LIMIT = 25 * 1024 * 1024
TTL = 3600
jobs = {}
cond = threading.Condition()


def cleanup():
    now = time.monotonic()
    for jid, job in list(jobs.items()):
        if now >= job["expires"]:
            del jobs[jid]
            cond.notify_all()


def claim(connection):
    # A stopped worker can leave a long poll behind. Never give it the next job.
    if select.select([connection], [], [], 0)[0]:
        return {"closed": True}
    for job in jobs.values():
        if job["state"] == "pending":
            job["state"] = "running"
            return job.pop("request")


def read(path, query, connection):
    if path == "/healthz":
        return 200, {"ok": True, "jobs": len(jobs)}
    poll = path == "/poll"
    wait = min(25, max(0, int(query.get("wait", ["20" if poll else "0"])[0])))
    if poll:
        payload = cond.wait_for(lambda: claim(connection), wait)
        return (200, payload) if payload and "id" in payload else (204, None)
    if not path.startswith("/jobs/"):
        return 404, {}
    jid = path[6:]
    job = jobs.get(jid)
    if not job:
        return 404, {}
    cursor = int(query.get("cursor", ["0"])[0])
    if not 0 <= cursor <= len(job["chunks"]):
        return 409, {}
    watch = "watch" in query
    cond.wait_for(lambda: jid not in jobs or job["state"] == "done"
                  or (not watch and len(job["chunks"]) > cursor), wait)
    if jid not in jobs:
        return 404, {}
    if watch:
        return 200, {"state": job["state"]}
    return 200, dict(state=job["state"], result=job["result"], chunks=job["chunks"][cursor:])


def post(path, data):
    if path == "/jobs":
        jid = uuid.uuid4().hex
        request = dict(id=jid, method=data["method"], path=data["path"],
                       headers=data.get("headers", {}), body_b64=data.get("body_b64", ""),
                       incremental=data.get("incremental") is True)
        jobs[jid] = dict(request=request, state="pending", chunks=[], size=0,
                         expires=time.monotonic() + TTL, result=None)
        cond.notify_all()
        return 202, {"id": jid, "incremental": True}
    prefix, jid, action = path.rsplit("/", 2)
    if prefix != "/jobs" or jid not in jobs:
        return 404, {}
    job = jobs[jid]
    if action == "cancel":
        del jobs[jid]  # Also used to acknowledge completed responses.
    elif action == "result" and job["state"] == "done" and job["result"] == data:
        return 200, {}
    elif job["state"] != "running":
        return 409, {}
    elif action == "chunk":
        seq, chunk = data["seq"], data["body_b64"]
        chunks = job["chunks"]
        if seq != len(chunks):
            # A POST whose acknowledgement was lost can safely be retried.
            if seq == len(chunks) - 1 and chunks and chunks[-1] == chunk:
                return 200, {}
            return 409, {}
        base64.b64decode(chunk, validate=True)
        if job["size"] + len(chunk) > LIMIT:
            return 413, {}
        job["size"] += len(chunk)
        chunks.append(chunk)
    elif action == "result":
        body = data.get("body_b64") or ""
        base64.b64decode(body, validate=True)
        job["result"] = dict(status=int(data["status"]), headers=dict(data.get("headers") or {}),
                             body_b64=body)
        job.update(state="done", expires=time.monotonic() + 120)
    else:
        return 404, {}
    cond.notify_all()
    return 200, {"ok": True}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def handle(self):
        try:
            super().handle()
        except ConnectionError:
            pass

    def log_message(self, *args):
        pass

    def dispatch(self):
        tokens = self.headers.get_all("X-Relay-Token", [])
        if not TOKEN or len(tokens) != 1 or not hmac.compare_digest(tokens[0].encode(), TOKEN.encode()):
            self.close_connection = True
            return 401, {}
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", 0))
        if not 0 <= length <= LIMIT or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return 413, {}
        data = json.loads(self.rfile.read(length)) if length else {}
        with cond:
            cleanup()
            if self.command == "POST":
                return post(url.path, data)
            return read(url.path, parse_qs(url.query), self.connection)

    def do_GET(self):
        try:
            code, obj = self.dispatch()
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.close_connection = True
            code, obj = 400, {}
        # Never serialize or write the response under the mailbox lock.
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("Configure RELAY_TOKEN before starting.")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
