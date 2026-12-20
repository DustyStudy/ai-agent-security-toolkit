"""Helpers for run.sh (stdlib only).

python helpers.py bulk ocsf FILE INDEX   # OpenSearch _bulk body, one doc per OCSF line
python helpers.py bulk cef  FILE INDEX   # one doc per CEF line: {"message": <line>}
python helpers.py pipeline               # the CEF ingest pipeline, as JSON
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).parent


def pipeline():
    return {
        "description": "agentsec CEF: header by grok, extension by script, msg as JSON",
        "processors": [
            {
                "grok": {
                    "field": "message",
                    "patterns": [
                        "CEF:%{INT:cef.version}\\|%{DATA:cef.vendor}\\|%{DATA:cef.product}"
                        "\\|%{DATA:cef.device_version}\\|%{DATA:cef.signature_id}"
                        "\\|%{DATA:cef.name}\\|%{INT:cef.severity}\\|%{GREEDYDATA:cef.extension}"
                    ],
                }
            },
            {
                "script": {
                    "lang": "painless",
                    "source": (HERE / "cef_parse.painless").read_text(encoding="utf-8"),
                }
            },
            {"json": {"field": "cef.ext.msg", "target_field": "cef.msg", "ignore_failure": True}},
            {"remove": {"field": "cef.extension"}},
        ],
    }


def bulk(kind, path, index):
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if kind == "ocsf":
            doc = json.loads(line)
            meta = {"index": {"_index": index, "_id": doc["metadata"]["uid"]}}
        else:
            doc = {"message": line}
            meta = {"index": {"_index": index}}
        print(json.dumps(meta))
        print(json.dumps(doc))


if __name__ == "__main__":
    if sys.argv[1] == "pipeline":
        print(json.dumps(pipeline()))
    else:
        bulk(*sys.argv[2:5])
