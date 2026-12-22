#!/usr/bin/env bash
# Real agentsec events -> a real OpenSearch -> queries. Writes each command and its raw
# output to output/NN-name.txt. Needs docker, curl and python. Run from this directory:
#   bash run.sh
set -u
cd "$(dirname "$0")"
OS=http://127.0.0.1:19200
NAME=agentsec-siem-evidence
IMAGE=opensearchproject/opensearch:3
REPO=$(cd ../../.. && pwd -W 2>/dev/null || (cd ../../.. && pwd))
export MSYS_NO_PATHCONV=1
rm -rf data output
mkdir -p output data

# step FILE COMMAND-STRING: record the command, run it, keep the output.
step() {
  { echo "\$ $2"; eval "$2"; echo "[exit $?]"; } > "output/$1.txt" 2>&1
  echo "== $1"; head -c 1500 "output/$1.txt"; echo
}

# 1. The events: ToolGuard decisions, written by agentsec's own sinks, inside a Linux container
#    with agentsec installed from this checkout (image from examples/deploy/envoy-istio).
step 00-generate "docker run --rm --user root -v '$REPO:/repo' agentsec-pdp-example python /repo/docs/evidence/siem/gen_events.py /repo/docs/evidence/siem/data"

# 2. OpenSearch, single node, security plugin off, published on loopback only.
step 01-start "docker run -d --name $NAME -p 127.0.0.1:19200:9200 -e discovery.type=single-node -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true -e OPENSEARCH_JAVA_OPTS='-Xms512m -Xmx512m' $IMAGE"
step 02-health "until curl -s '$OS/_cluster/health?wait_for_status=yellow&timeout=5s'; do sleep 3; done; echo; curl -s $OS/ | head -n 12"

# 3. OCSF JSON: index with a date mapping for time, then the bulk API.
step 03-ocsf-index "curl -s -XPUT $OS/agentsec-ocsf -H 'content-type: application/json' -d @mapping-ocsf.json"
step 04-ocsf-bulk "python helpers.py bulk ocsf data/agentsec.ocsf.ndjson agentsec-ocsf | curl -s -XPOST '$OS/_bulk?refresh=true' -H 'content-type: application/x-ndjson' --data-binary @- | python -c \"import json,sys; r=json.load(sys.stdin); print('errors:', r['errors'], 'items:', len(r['items']), 'statuses:', sorted({i['index']['status'] for i in r['items']}))\""

# 4. CEF lines: an ingest pipeline (grok header + a script for the extension), then bulk.
step 05-cef-pipeline "python helpers.py pipeline | curl -s -XPUT $OS/_ingest/pipeline/agentsec-cef -H 'content-type: application/json' --data-binary @-"
step 06-cef-index "curl -s -XPUT $OS/agentsec-cef -H 'content-type: application/json' -d @mapping-cef.json"
step 07-cef-bulk "python helpers.py bulk cef data/agentsec.cef agentsec-cef | curl -s -XPOST '$OS/_bulk?refresh=true&pipeline=agentsec-cef' -H 'content-type: application/x-ndjson' --data-binary @- | python -c \"import json,sys; r=json.load(sys.stdin); print('errors:', r['errors'], 'items:', len(r['items']), 'statuses:', sorted({i['index']['status'] for i in r['items']})); print([i['index']['error'] for i in r['items'] if 'error' in i['index']][:2])\""

# 5. Queries.
step 10-counts "curl -s '$OS/agentsec-ocsf/_count?pretty'; curl -s '$OS/agentsec-cef/_count?pretty'"
step 11-ocsf-by-activity "curl -s -XPOST '$OS/agentsec-ocsf/_search?pretty' -H 'content-type: application/json' -d @queries/ocsf-by-activity.json"
step 12-ocsf-denied "curl -s -XPOST '$OS/agentsec-ocsf/_search?pretty' -H 'content-type: application/json' -d @queries/ocsf-denied.json"
step 13-ocsf-severity "curl -s -XPOST '$OS/agentsec-ocsf/_search?pretty' -H 'content-type: application/json' -d @queries/ocsf-severity.json"
step 14-cef-by-signature "curl -s -XPOST '$OS/agentsec-cef/_search?pretty' -H 'content-type: application/json' -d @queries/cef-by-signature.json"
step 15-cef-denied "curl -s -XPOST '$OS/agentsec-cef/_search?pretty' -H 'content-type: application/json' -d @queries/cef-denied.json"
step 16-cef-forged "curl -s -XPOST '$OS/agentsec-cef/_search?pretty' -H 'content-type: application/json' -d @queries/cef-forged.json"

# 6. Tear down.
step 99-teardown "docker rm -f $NAME; docker ps -a --filter name=$NAME --format '{{.Names}}' | wc -l"
