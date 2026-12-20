"""``agentsec classifier serve``: run the injection classifier as a sidecar service."""

from __future__ import annotations

import argparse
import os
import sys

ORDER = 1000


def cmd_classifier(args: argparse.Namespace) -> int:
    from agentsec.middleware import classifier as clf

    token = os.environ.get(clf.TOKEN_ENV) or None  # never on the command line (it shows in ps)
    try:
        model = clf.HFClassifier(
            args.model or clf.DEFAULT_MODEL, allow_download=args.allow_download
        )
        server = clf.serve(model, args.host, args.port, token=token)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"agentsec classifier: {exc}", file=sys.stderr)
        return 2
    host, port = str(server.server_address[0]), server.server_address[1]  # AF_INET: host is str
    print(
        f"classifier service on http://{host}:{port} (POST /v1/classify, GET /healthz)",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def register(subparsers: argparse._SubParsersAction) -> None:
    c = subparsers.add_parser("classifier", help="Run the injection classifier as a service.")
    sub = c.add_subparsers(dest="action", required=True)
    s = sub.add_parser(
        "serve",
        help="Serve a Hugging Face prompt-injection model over HTTP (needs the classifier extra).",
    )
    s.add_argument("--model", default=None, help="model id or local path (default: the built-in)")
    s.add_argument(
        "--host", default="127.0.0.1", help="a non-loopback host needs $AGENTSEC_CLASSIFIER_TOKEN"
    )
    s.add_argument("--port", type=int, default=8765)
    s.add_argument(
        "--allow-download", action="store_true", help="let the model be fetched from the Hub"
    )
    c.set_defaults(func=cmd_classifier)
