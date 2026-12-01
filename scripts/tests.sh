#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# The haTls test suite. Runs inside the VM (scripts/vm.sh) as root, from the
# repository root, with the module loaded. Clients: curl and openssl s_client
# (OpenSSL), Python's ssl module, and Go's crypto/tls.
set -uo pipefail

T=$(mktemp -d)
fails=0

ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }

# Self-signed certificates for localhost / 127.0.0.1, one per key type.
mkcert() {
	openssl req -x509 -newkey "$1" $2 -nodes -days 2 -subj /CN=localhost \
		-addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
		-keyout "$T/$3.key" -out "$T/$3.pem" 2>/dev/null
}
mkcert ec "-pkeyopt ec_paramgen_curve:P-256" ec
mkcert rsa:2048 "" rsa
mkcert ed25519 "" ed

# start PORT MODE CERT [flags]
start() {
	tools/hatls_server -p "$1" -m "$2" "${@:4}" "$T/$3.pem" "$T/$3.key" \
		2>>"$T/server-$1.log" &
	for _ in $(seq 50); do
		ss -Hltn "sport = :$1" | grep -q . && return 0
		sleep 0.05
	done
	echo "server on port $1 did not start:"
	cat "$T/server-$1.log"
	exit 1
}

start 8443 http ec
start 8444 echo ec
start 8445 http rsa
start 8446 http ed
start 8447 http ec -r

s_client() {
	local port=$1
	shift
	timeout 10 openssl s_client -connect "127.0.0.1:$port" -CAfile "$T/ec.pem" \
		-verify_return_error "$@" 2>&1
}

echo "--- handshakes"
out=$(curl -sS --cacert "$T/ec.pem" https://127.0.0.1:8443/ 2>&1)
[[ $out == "hello from haTls" ]] && ok "curl, ECDSA P-256 certificate" || bad "curl ECDSA: $out"

out=$(curl -sS --cacert "$T/rsa.pem" https://127.0.0.1:8445/ 2>&1)
[[ $out == "hello from haTls" ]] && ok "curl, RSA-2048 certificate (RSA-PSS)" || bad "curl RSA: $out"

out=$(curl -sS --cacert "$T/ed.pem" https://127.0.0.1:8446/ 2>&1)
[[ $out == "hello from haTls" ]] && ok "curl, Ed25519 certificate" || bad "curl Ed25519: $out"

out=$(s_client 8444 -brief </dev/null)
if grep -q "Protocol version: TLSv1.3" <<<"$out" &&
   grep -q "Ciphersuite: TLS_AES_128_GCM_SHA256" <<<"$out" &&
   grep -q "Verification: OK" <<<"$out" &&
   grep -q "Server Temp Key: X25519" <<<"$out"; then
	ok "openssl s_client: TLS 1.3, AES-128-GCM, X25519, certificate verified"
else
	bad "openssl s_client: $out"
fi

echo "--- data"
want=$(python3 -c 'import sys; n=50_000_000; sys.stdout.buffer.write((b"abcdefghijklmnopqrstuvwxyz"*(n//26+1))[:n])' | sha256sum)
got=$(curl -sS --cacert "$T/ec.pem" -o >(sha256sum >"$T/got.sha") \
	-w '%{speed_download}' https://127.0.0.1:8443/bytes/50000000 2>&1)
sleep 0.2
if [[ $(cat "$T/got.sha") == "$want" ]]; then
	ok "curl, 50 MB download, $((${got%.*} / 1000000)) MB/s in the VM"
else
	bad "curl 50 MB download: $got"
fi

out=$(python3 scripts/clients.py echo 8444 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$(tools/goclient/hatls-goclient -addr 127.0.0.1:8444 -ca "$T/ec.pem" -n 20 -size 100000 2>&1) \
	&& ok "$out" || bad "$out"
out=$(python3 scripts/clients.py concurrent 8443 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"

echo "--- key update"
for k in K k; do
	out=$( (echo before; sleep 0.3; echo $k; sleep 0.3; echo after; sleep 0.5) | s_client 8444)
	if grep -q KEYUPDATE <<<"$out" && grep -qx before <<<"$out" && grep -qx after <<<"$out"; then
		[[ $k == K ]] && ok "client KeyUpdate(update_requested): server rekeys both ways" \
			      || ok "client KeyUpdate(update_not_requested)"
	else
		bad "KeyUpdate $k: $out"
	fi
done

echo "--- failures"
out=$(s_client 8444 -tls1_2 </dev/null)
grep -q "alert protocol version" <<<"$out" && ok "TLS 1.2 client refused (protocol_version)" || bad "TLS 1.2: $out"

out=$(s_client 8444 -tls1_3 -groups P-256 </dev/null)
grep -q "alert handshake failure" <<<"$out" && ok "no X25519 key share refused (handshake_failure)" || bad "P-256 only: $out"

out=$(s_client 8444 -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 </dev/null)
grep -q "alert handshake failure" <<<"$out" && ok "no AES-128-GCM refused (handshake_failure)" || bad "AES-256 only: $out"

out=$(curl -sS https://127.0.0.1:8443/ 2>&1)
rc=$?
[[ $rc == 60 ]] && ok "curl rejects the untrusted certificate (exit 60)" || bad "untrusted cert: rc $rc $out"

out=$(curl -sS --cacert "$T/ec.pem" https://127.0.0.1:8447/ 2>&1)
grep -q "internal error" <<<"$out" && ok "signer refusal fails the handshake (internal_error)" || bad "refusing signer: $out"

out=$(python3 scripts/clients.py garbage 8443 2>&1) && ok "$out" || bad "$out"
out=$(python3 scripts/clients.py api 2>&1) && ok "$out" || bad "$out"

out=$(curl -sS --cacert "$T/ec.pem" https://127.0.0.1:8443/ 2>&1)
[[ $out == "hello from haTls" ]] && ok "server still serves after the failures" || bad "after failures: $out"

kill $(jobs -p) 2>/dev/null
wait 2>/dev/null
echo "--- server logs"
for f in "$T"/server-*.log; do
	echo "$(basename "$f"): $(sort "$f" | uniq -c | sort -rn | head -5 | tr -s ' ' | paste -sd ';')"
done
rm -rf "$T"
(( fails == 0 )) && echo "all tests passed" || echo "$fails test(s) failed"
exit $(( fails > 0 ))
