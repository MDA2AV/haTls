#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# The haTls test suite. Runs inside the VM (scripts/vm.sh) as root, from the
# repository root, with the module loaded. Clients: curl and openssl s_client
# (OpenSSL), Python's ssl module, and Go's crypto/tls. Servers: hatls_server
# (a blocking thread per connection) and hatls_uring (one thread, one
# io_uring, the signer on the same ring).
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
# A certificate of about 40 KB: the server's flight needs three records and,
# with a small send buffer, several rounds of TCP saying it has room again.
names=$(python3 -c 'print(",".join(f"DNS:host{i}.hatls.test" for i in range(1700)))')
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,$names" \
	-keyout "$T/big.key" -out "$T/big.pem" 2>/dev/null

# start PORT MODE CERT [flags], or start_uring for the io_uring server
start() { server tools/hatls_server "$@"; }
start_uring() { server tools/hatls_uring "$@"; }
server() {
	"$1" -p "$2" -m "$3" "${@:5}" "$T/$4.pem" "$T/$4.key" 2>>"$T/server-$2.log" &
	shift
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
start 8448 banner ec
start 8449 http big -b 4096

start_uring 8450 http ec
start_uring 8451 echo ec
start_uring 8452 http ec -z
start_uring 8453 http ec -d 300
start_uring 8454 http ec -s
start_uring 8455 http big -b 4096
start_uring 8456 banner ec
uring_pid=$(ss -Hltnp "sport = :8450" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)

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

# download PORT CA BYTES: GET /bytes/N, check every byte; prints MB/s
download() {
	local want got
	want=$(python3 -c "import sys; n=$3; sys.stdout.buffer.write((b'abcdefghijklmnopqrstuvwxyz'*(n//26+1))[:n])" | sha256sum)
	got=$(curl -sS --cacert "$T/$2.pem" -o >(sha256sum >"$T/got.sha") \
		-w '%{speed_download}' "https://127.0.0.1:$1/bytes/$3" 2>&1)
	sleep 0.2
	[[ $(cat "$T/got.sha") == "$want" ]] && echo $((${got%.*} / 1000000)) || { echo "$got"; return 1; }
}

# ms since the epoch
now() { echo $(( $(date +%s%N) / 1000000 )); }

echo "--- data"
out=$(download 8443 ec 50000000) && ok "curl, 50 MB download, $out MB/s in the VM" || bad "curl 50 MB download: $out"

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

echo "--- never blocking (blocking server)"
out=$(python3 scripts/clients.py slow 8444 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$(python3 scripts/clients.py banner 8448 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$(curl -sS --cacert "$T/big.pem" https://127.0.0.1:8449/ 2>&1)
[[ $out == "hello from haTls" ]] && ok "curl, a 40 KB certificate through a 4 KB send buffer" || bad "big certificate: $out"
out=$(download 8449 big 4000000) && ok "curl, 4 MB through a 4 KB send buffer: TCP full at every record" || bad "small send buffer: $out"

echo "--- io_uring: one thread, the signer on the same ring"
out=$(curl -sS --cacert "$T/ec.pem" https://127.0.0.1:8450/ 2>&1)
[[ $out == "hello from haTls" ]] && ok "curl, multishot accept and recv, provided buffers" || bad "io_uring curl: $out"
out=$(download 8450 ec 50000000) && ok "curl, 50 MB download, $out MB/s" || bad "io_uring 50 MB: $out"
out=$(download 8452 ec 50000000)
if [[ $? == 0 ]] && grep -q "SEND_ZC refused (Operation not supported)" "$T/server-8452.log"; then
	ok "SEND_ZC refused as on every TCP ULP, IORING_OP_SEND fallback: 50 MB, $out MB/s"
else
	bad "SEND_ZC fallback: $out"
fi
out=$(python3 scripts/clients.py echo 8451 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$(tools/goclient/hatls-goclient -addr 127.0.0.1:8451 -ca "$T/ec.pem" -n 20 -size 100000 2>&1) \
	&& ok "$out" || bad "$out"
out=$(python3 scripts/clients.py concurrent 8450 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$( (echo before; sleep 0.3; echo K; sleep 0.3; echo after; sleep 0.5) | s_client 8451)
if grep -q KEYUPDATE <<<"$out" && grep -qx before <<<"$out" && grep -qx after <<<"$out"; then
	ok "client KeyUpdate(update_requested) on io_uring"
else
	bad "io_uring KeyUpdate: $out"
fi
out=$(python3 scripts/clients.py slow 8451 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$(python3 scripts/clients.py banner 8456 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$(python3 scripts/clients.py idle 8450 "$T/ec.pem" 2>&1) && ok "$out" || bad "$out"
out=$(curl -sS --cacert "$T/big.pem" https://127.0.0.1:8455/ 2>&1)
[[ $out == "hello from haTls" ]] && ok "curl, a 40 KB certificate through a 4 KB send buffer" || bad "io_uring big certificate: $out"
out=$(download 8455 big 4000000) && ok "curl, 4 MB through a 4 KB send buffer: TCP full at every record" || bad "io_uring small send buffer: $out"

# 40 handshakes whose signatures each take 300 ms: together, not one by one.
t0=$(now)
pids=()
for i in $(seq 40); do
	curl -sS --cacert "$T/ec.pem" https://127.0.0.1:8453/ >"$T/slow-$i.out" 2>&1 &
	pids+=($!)
done
wait "${pids[@]}"
took=$(( $(now) - t0 ))
good=$(cat "$T"/slow-*.out | grep -cx "hello from haTls")
if (( good == 40 && took < 3000 )); then
	ok "40 handshakes, each signed 300 ms late, all done in $took ms"
else
	bad "delayed signer: $good of 40 in $took ms"
fi

# A signer that never answers: the kernel gives up at its deadline.
echo 1000 >/sys/module/hatls/parameters/sign_timeout_ms
t0=$(now)
out=$(curl -sS --cacert "$T/ec.pem" https://127.0.0.1:8454/ 2>&1)
took=$(( $(now) - t0 ))
echo 10000 >/sys/module/hatls/parameters/sign_timeout_ms
if grep -q "internal error" <<<"$out" && (( took >= 900 && took < 5000 )); then
	ok "silent signer: handshake failed at the 1 s deadline ($took ms, internal_error)"
else
	bad "silent signer: $took ms: $out"
fi

# io_uring hands work it can't do without blocking to io-wq worker threads.
workers=$(cat /proc/"$uring_pid"/task/*/comm 2>/dev/null | grep -c '^iou-wrk' || true)
threads=$(ls /proc/"$uring_pid"/task | wc -l)
if [[ -n $uring_pid ]] && (( workers == 0 && threads == 1 )); then
	ok "io_uring server: 1 thread, no io-wq worker ever needed"
else
	bad "io_uring server $uring_pid: $threads threads, $workers io-wq workers"
fi

kill $(jobs -p) 2>/dev/null
wait 2>/dev/null
echo "--- server logs"
for f in "$T"/server-*.log; do
	echo "$(basename "$f"): $(sort "$f" | uniq -c | sort -rn | head -5 | tr -s ' ' | paste -sd ';')"
done
rm -rf "$T"
(( fails == 0 )) && echo "all tests passed" || echo "$fails test(s) failed"
exit $(( fails > 0 ))
