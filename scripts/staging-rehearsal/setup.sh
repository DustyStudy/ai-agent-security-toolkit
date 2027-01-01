#!/bin/bash
# One-off: throwaway CA and certificates, bundle signing key, DLP key, signed bundles (revisions 1 and 2),
# gateway.yaml for $MODE. Everything goes to $WORK; nothing here is a real secret.
set -euo pipefail
. "$(dirname "$0")/env.sh"
[ "$MODE" != own ] || { echo "MODE=own has no stand-ins to set up" >&2; exit 1; }
mkdir -p "$WORK"/{pki,conf,log,idp,host}; cd "$WORK/pki"
ca(){ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $1.key -out $1.crt -days 7 \
  -subj "/CN=$2" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null; }
leaf(){ printf "subjectAltName=$4\nextendedKeyUsage=serverAuth\n" > $1.ext
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $1.key -out $1.csr -subj "/CN=$2" 2>/dev/null
  openssl x509 -req -in $1.csr -CA $3.crt -CAkey $3.key -CAcreateserial -out $1.crt -days 7 \
    -extfile $1.ext 2>/dev/null; cat $1.crt $3.crt > $1.chain.crt; }
ca ca "agentsec staging internal CA"; ca rogue "untrusted rogue CA"
leaf models models.stg.internal ca "DNS:models.stg.internal,DNS:models-b.stg.internal"
leaf mcp mcp.stg.internal ca "DNS:mcp.stg.internal"
leaf siem siem.stg.internal ca "DNS:siem.stg.internal"
leaf rogue-models rogue.stg.internal rogue "DNS:rogue.stg.internal"
mkdir -p "$WORK/conf/pki"; cp ca.crt "$WORK/conf/pki/ca.crt"; cp ca.crt "$WORK/conf/pki/trust-bundle.crt"
openssl genpkey -algorithm ed25519 -out "$WORK/host/bundle-signing.pem"
openssl pkey -in "$WORK/host/bundle-signing.pem" -pubout -out "$WORK/conf/bundle-signing.pub"
openssl rand -hex 32 > "$WORK/host/dlp.key"
openssl rand -hex 32 > "$WORK/host/proxy.secret"   # identity.header_secret: the sidecar proves itself
sed -e "s/\${PORT_MODEL_A}/$PORT_MODEL_A/; s/\${PORT_MODEL_B}/$PORT_MODEL_B/; s/\${PORT_ROGUE}/$PORT_ROGUE/" \
    -e "s/\${PORT_MCP}/$PORT_MCP/; s/\${PORT_SIEM}/$PORT_SIEM/" "$KIT/conf/gateway.yaml.tmpl" > "$WORK/conf/gateway.yaml"
for rev in 1 2; do
  d="$WORK/conf/bundle-v$rev"; rm -rf "$d"; cp -r "$KIT/conf/bundle" "$d"
  sed -i -e "s/^revision: 1/revision: $rev/" -e "s/^expires: .*/expires: '$(date -u -d "+7 days" +%Y-%m-%dT%H:%M:%SZ)'/" "$d/manifest.yaml"
  docker run --rm --user 0 -v "$WORK/conf:/c" -v "$WORK/host:/h:ro" --entrypoint agentsec "$GW_IMAGE" \
    bundle sign /c/bundle-v$rev --key file:/h/bundle-signing.pem
done
echo '{"alice@stg.example": ["ml-platform"], "bob@stg.example": ["support"], "dave@stg.example": ["contractors"], "erin@stg.example": ["ml-platform"], "frank@stg.example": ["crm"], "grace@stg.example": ["ops"], "heidi@stg.example": ["support"], "carol@stg.example": ["ml-platform"], "judy@stg.example": ["crm"]}' > "$WORK/idp/users.json"
touch "$WORK"/log/{mcp_calls.jsonl,siem.jsonl,siem-auth.log,chat.jsonl}
chmod -R a+rX "$WORK"; chmod -R a+rwX "$WORK/log" "$WORK/idp"
echo "setup done in $WORK (MODE=$MODE)"
