"""Identity proxy stand-in (oauth2-proxy role). SSO session = cookie sso=<user>; the user must exist
in /idp/users.json (the IdP directory, re-read per request). Client-sent X-Auth-Request-* headers are
dropped. Runs as a sidecar in the gateway's network namespace, so the gateway sees a loopback peer.
8080 goes to the gateway, 8081 to its approval pages."""

import http.client
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UP = {8080: ("127.0.0.1", 8443), 8081: ("127.0.0.1", 8787)}
HOP = {
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "upgrade",
    "proxy-connection",
    "host",
    "content-length",
}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _go(self):
        users = json.load(open("/idp/users.json"))
        cookie = dict(
            p.strip().split("=", 1)
            for p in (self.headers.get("Cookie") or "").split(";")
            if "=" in p
        )
        user = cookie.get("sso")
        hdrs = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in HOP
            and not k.lower().startswith(("x-auth-request-", "x-agentsec-proxy-secret"))
            and k.lower() != "cookie"
        }
        if user:
            if user not in users:
                b = b'{"error":"sso_session_invalid"}'
                self.send_response(401)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            hdrs["X-Auth-Request-User"] = user
            hdrs["X-Auth-Request-Groups"] = ",".join(users[user])
            hdrs["X-Agentsec-Proxy-Secret"] = os.environ["AGENTSEC_PROXY_SECRET"]
        else:
            b = b'{"error":"login_required"}'
            self.send_response(401)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        hdrs["Host"] = "gateway.stg.internal"
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        c = http.client.HTTPConnection(*UP[self.server.server_port], timeout=30)
        c.request(self.command, self.path, body=body, headers=hdrs)
        r = c.getresponse()
        data = r.read()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = _go


approvals = ThreadingHTTPServer(("0.0.0.0", 8081), H)  # noqa: S104 (staging stand-in)
threading.Thread(target=approvals.serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()  # noqa: S104 (staging stand-in)
