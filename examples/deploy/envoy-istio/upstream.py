"""Stand-in MCP server for the demo: answers 200 with the request line and the headers it got,
so the example shows what Envoy forwards after an allow. Not an MCP implementation."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Echo(BaseHTTPRequestHandler):
    def _echo(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        out = json.dumps(
            {
                "upstream": "reached",
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = _echo


# All interfaces: the container's address on the compose network, which publishes no port.
ThreadingHTTPServer(("0.0.0.0", 9000), Echo).serve_forever()  # noqa: S104
