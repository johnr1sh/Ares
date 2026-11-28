#!/usr/bin/env bash
# Negative mutual-TLS and certificate-pin tests for the native ARES runtime.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/target/debug/ares-peer"
WORK="$(mktemp -d)"
A_PID=""
B_PID=""
cleanup() {
  [[ -n "$A_PID" ]] && kill "$A_PID" 2>/dev/null || true
  [[ -n "$B_PID" ]] && kill "$B_PID" 2>/dev/null || true
  [[ -n "$A_PID" ]] && wait "$A_PID" 2>/dev/null || true
  [[ -n "$B_PID" ]] && wait "$B_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

[[ -x "$BIN" ]] || { echo "build first: cargo build --bin ares-peer" >&2; exit 2; }
command -v openssl >/dev/null || { echo "missing command: openssl" >&2; exit 2; }

make_ca() {
  local name="$1"
  mkdir -p "$WORK/$name"
  openssl req -x509 -newkey ed25519 -nodes \
    -keyout "$WORK/$name/ca.key" -out "$WORK/$name/ca.pem" \
    -subj "/CN=ARES $name test CA" -days 1 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  openssl x509 -in "$WORK/$name/ca.pem" -outform DER -out "$WORK/$name/ca.der"
}

make_peer() {
  local name="$1"
  local ca="$2"
  local dir="$WORK/$name"
  mkdir -p "$dir"
  openssl req -new -newkey ed25519 -nodes \
    -keyout "$dir/$name.key" -out "$dir/$name.csr" \
    -subj "/CN=$name" >/dev/null 2>&1
  cat > "$dir/$name.ext" <<EOF
subjectAltName=DNS:$name
extendedKeyUsage=serverAuth,clientAuth
keyUsage=digitalSignature
basicConstraints=critical,CA:FALSE
EOF
  openssl x509 -req -in "$dir/$name.csr" \
    -CA "$WORK/$ca/ca.pem" -CAkey "$WORK/$ca/ca.key" -CAcreateserial \
    -out "$dir/$name.pem" -days 1 -extfile "$dir/$name.ext" >/dev/null 2>&1
  openssl x509 -in "$dir/$name.pem" -outform DER -out "$dir/$name.der"
  openssl pkey -in "$dir/$name.key" -outform DER -out "$dir/$name-key.der"
}

pin_for() {
  openssl x509 -in "$WORK/$1/$1.pem" -noout -fingerprint -sha256 \
    | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
}

write_nonce_state() {
  printf 'ARSN\0\0\0\0\0\0\0\0\377\377\377\377\377\377\377\377' > "$1"
  chmod 600 "$1"
}

start_peers() {
  local a_port="$1"
  local b_port="$2"
  local a_ca="$3"
  local b_ca="$4"
  local a_pin="$5"
  local b_pin="$6"
  local tag="$7"
  local session="$WORK/$tag.session.key"
  local a_nonce="$WORK/$tag.a.nonce"
  local b_nonce="$WORK/$tag.b.nonce"
  openssl rand -out "$session" 32
  chmod 600 "$session"
  write_nonce_state "$a_nonce"
  write_nonce_state "$b_nonce"
  local session_id="11223344556677889900aabbccddeeff"

  "$BIN" a "127.0.0.1:$a_port" "127.0.0.1:$b_port" b \
    "$WORK/$a_ca/ca.der" "$WORK/a/a.der" "$WORK/a/a-key.der" \
    "$a_pin" "$session_id" "$session" "$a_nonce" \
    > "$WORK/$tag.a.log" 2>&1 &
  A_PID=$!
  "$BIN" b "127.0.0.1:$b_port" "127.0.0.1:$a_port" a \
    "$WORK/$b_ca/ca.der" "$WORK/b/b.der" "$WORK/b/b-key.der" \
    "$b_pin" "$session_id" "$session" "$b_nonce" \
    > "$WORK/$tag.b.log" 2>&1 &
  B_PID=$!
}

stop_peers() {
  [[ -n "$A_PID" ]] && kill "$A_PID" 2>/dev/null || true
  [[ -n "$B_PID" ]] && kill "$B_PID" 2>/dev/null || true
  [[ -n "$A_PID" ]] && wait "$A_PID" 2>/dev/null || true
  [[ -n "$B_PID" ]] && wait "$B_PID" 2>/dev/null || true
  A_PID=""
  B_PID=""
}

base_port=$((46000 + ($$ % 5000)))
echo "Negative case 1: trusted CA but incorrect pinned peer fingerprint..."
make_ca trusted-ca
make_peer a trusted-ca
make_peer b trusted-ca
A_PIN="$(pin_for a)"
B_PIN="$(pin_for b)"
WRONG_PIN="0000000000000000000000000000000000000000000000000000000000000000"
start_peers "$base_port" "$((base_port + 1))" trusted-ca trusted-ca "$WRONG_PIN" "$A_PIN" wrong-pin
for _ in $(seq 1 40); do
  grep -q "peer certificate SHA-256 pin mismatch" "$WORK/wrong-pin.a.log" && break
  sleep 0.2
done
grep -q "peer certificate SHA-256 pin mismatch" "$WORK/wrong-pin.a.log"
! grep -q "ARES_UDP_SESSION_READY" "$WORK/wrong-pin.a.log"
stop_peers
echo "PASS: wrong certificate pin blocks UDP session activation"

echo "Negative case 2: valid pins but mutually untrusted certificate authorities..."
make_ca untrusted-ca
# Re-issue the same endpoint names under different roots; each peer trusts only
# its own root, so neither remote certificate chains to its configured CA.
openssl x509 -req -in "$WORK/a/a.csr" \
  -CA "$WORK/trusted-ca/ca.pem" -CAkey "$WORK/trusted-ca/ca.key" \
  -CAcreateserial -out "$WORK/a/a.pem" -days 1 \
  -extfile "$WORK/a/a.ext" >/dev/null 2>&1
# Use an unrelated CA for B's leaf.
openssl req -new -newkey ed25519 -nodes \
  -keyout "$WORK/b/b.key" -out "$WORK/b/b.csr" -subj "/CN=b" >/dev/null 2>&1
openssl x509 -req -in "$WORK/b/b.csr" \
  -CA "$WORK/untrusted-ca/ca.pem" -CAkey "$WORK/untrusted-ca/ca.key" \
  -CAcreateserial -out "$WORK/b/b.pem" -days 1 \
  -extfile "$WORK/b/b.ext" >/dev/null 2>&1
# Refresh A's DER and pin; B's peer pin points at that A certificate.
openssl x509 -in "$WORK/a/a.pem" -outform DER -out "$WORK/a/a.der"
openssl pkey -in "$WORK/a/a.key" -outform DER -out "$WORK/a/a-key.der"
openssl x509 -in "$WORK/b/b.pem" -outform DER -out "$WORK/b/b.der"
openssl pkey -in "$WORK/b/b.key" -outform DER -out "$WORK/b/b-key.der"
A_PIN="$(pin_for a)"
B_PIN="$(pin_for b)"
start_peers "$((base_port + 2))" "$((base_port + 3))" trusted-ca untrusted-ca "$B_PIN" "$A_PIN" untrusted
sleep 4
! grep -q "ARES_UDP_SESSION_READY" "$WORK/untrusted.a.log"
! grep -q "ARES_UDP_SESSION_READY" "$WORK/untrusted.b.log"
grep -Eq "ARES_TLS_RETRY|ARES_INBOUND_AUTH_FAILED" "$WORK/untrusted.a.log" "$WORK/untrusted.b.log"
stop_peers
echo "PASS: untrusted certificate chains prevent UDP session activation"
echo "VALIDATED: wrong peer pin and untrusted certificate-chain rejection."
