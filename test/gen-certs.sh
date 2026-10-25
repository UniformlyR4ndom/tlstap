#!/usr/bin/env bash
# Generates a throwaway test PKI:
#   ca            root CA (CN=root.local)
#   int-1         intermediate CA, signed by ca
#   server        server certificate, signed by ca
#   client        client certificate, signed by ca
#   client-int-1  client certificate, signed by int-1 (+ client-int-1-chain.pem)
#
# Usage: test/gen-certs.sh [-f] [outdir] [extra-server-name...]
#   outdir defaults to test/certs. Extra names are added to the server certificate's
#   subjectAltName (IP addresses are recognized). -f overwrites existing files.
set -euo pipefail

usage() {
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
}

force=0
if [[ "${1:-}" == "-f" ]]; then
    force=1
    shift
fi
[[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && usage

out="${1:-$(dirname "$0")/certs}"
[[ $# -gt 0 ]] && shift

days=365
files=(ca int-1 server client client-int-1)

mkdir -p "$out"
if [[ $force -eq 0 ]]; then
    for f in "${files[@]}"; do
        if [[ -e "$out/$f.pem" || -e "$out/$f.key" ]]; then
            echo "$out/$f.pem or $out/$f.key already exists; use -f to overwrite" >&2
            exit 1
        fi
    done
fi

tmp="$(mktemp -d)"
trap 'rm -r "$tmp"' EXIT

serial() {
    echo "0x$(openssl rand -hex 16)"
}

# issue <name> <cn> <issuer> <extensions>
issue() {
    local name="$1" cn="$2" issuer="$3" ext="$4"
    printf '%s\n' "$ext" > "$tmp/$name.ext"
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$cn" \
        -keyout "$out/$name.key" -out "$tmp/$name.csr" 2>/dev/null
    openssl x509 -req -in "$tmp/$name.csr" -CA "$out/$issuer.pem" -CAkey "$out/$issuer.key" \
        -set_serial "$(serial)" -days "$days" -extfile "$tmp/$name.ext" -out "$out/$name.pem" 2>/dev/null
}

openssl req -x509 -newkey rsa:2048 -nodes -days "$days" -subj "/CN=root.local" \
    -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$out/ca.key" -out "$out/ca.pem" 2>/dev/null

issue int-1 int-1.local ca "basicConstraints=critical,CA:true
keyUsage=critical,keyCertSign,cRLSign"

sans="DNS:server.local,DNS:echo.local,DNS:echoserver.local,DNS:test.local,DNS:localhost,IP:127.0.0.1"
for name in "$@"; do
    if [[ "$name" =~ ^[0-9.]+$ || "$name" == *:* ]]; then
        sans="$sans,IP:$name"
    else
        sans="$sans,DNS:$name"
    fi
done

issue server echoserver.local ca "keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$sans"

issue client test-client.local ca "keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth"

issue client-int-1 test-client-int-1.local int-1 "keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth"

cat "$out/client-int-1.pem" "$out/int-1.pem" > "$out/client-int-1-chain.pem"
chmod 600 "$out"/*.key

echo "Wrote test PKI to $out (valid $days days). Trust $out/ca.pem in clients."
