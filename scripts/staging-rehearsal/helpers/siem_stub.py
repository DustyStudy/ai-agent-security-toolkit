"""HTTPS SIEM collector stub: appends each POST body to /log/siem.jsonl. POST /chat is the chat
webhook that approval requests go to: /log/chat.jsonl."""

import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/chat":
            with open("/log/chat.jsonl", "ab") as f:
                f.write(b.rstrip(b"\n") + b"\n")
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        ok = self.headers.get("Authorization") == "Bearer siem-staging-token-0123456789"
        with open("/log/siem.jsonl", "ab") as f:
            f.write(b.rstrip(b"\n") + b"\n")
        with open("/log/siem-auth.log", "a") as f:
            f.write(("ok" if ok else "BADAUTH") + "\n")
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", "0")
        self.end_headers()


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv = ThreadingHTTPServer(("0.0.0.0", 8443), H)  # noqa: S104 (staging stand-in)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
