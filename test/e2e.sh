#!/usr/bin/env bash
# Command-line checks against a running stack.
#
#   test/e2e.sh               public stack on :443 (run on the VPS, connects to 127.0.0.1)
#   POC_LOCAL=1 test/e2e.sh   local stack on 127.0.0.1:8443 with the throwaway CA
#
# The happy path through Anubis needs a browser: see test/browser.py.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
L=$PWD/.local
[[ -f $L/poc.env ]] && . "$L/poc.env"
DOMAIN=${DOMAIN:-example.com}
GATE=gate.$DOMAIN
APP=app.$DOMAIN

if [[ ${POC_LOCAL:-0} == 1 ]]; then
	SFX=-local CONNECT_IP=127.0.0.1 PORT=8443 URLPORT=:8443 MINT_ADDR=127.0.0.1:28081
	CA=(--cacert "$L/localca/ca.pem")
	BACKEND_KEY=$L/localca/backend/key.pem
else
	# Run on the VPS itself; set CONNECT_IP to test through another of its addresses.
	SFX='' CONNECT_IP=${CONNECT_IP:-127.0.0.1} PORT=443 URLPORT='' MINT_ADDR=127.0.0.1:18081
	CA=()
	BACKEND_KEY=$L/backend-certs/key.pem
fi
MY_IP=$(ip -4 route get "$CONNECT_IP" | grep -oP 'src \K\S+')
CURL=(curl -sS -m 15 --connect-to "::$CONNECT_IP:$PORT" "${CA[@]}")

pass=0 fail=0
ok() { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n        %s\n' "$1" "${2:-}"; }
# Gate log lines for connections from this script only: the public stack also
# gets traffic from scanners and real visitors.
gate_log() { podman logs "poc-gate$SFX" 2>&1 | grep -c "conn $MY_IP sni=.*: $1 " || true; }
# SHA-256 of a public key in DER form; empty when there is no key to hash.
spki() {
	local pem
	pem=$(cat)
	[[ $pem == *'BEGIN PUBLIC KEY'* ]] || return 0
	openssl pkey -pubin -outform der <<<"$pem" 2>/dev/null | sha256sum | cut -d' ' -f1
}
served_spki() { # SNI
	openssl s_client -connect "$CONNECT_IP:$PORT" -servername "$1" </dev/null 2>/dev/null |
		openssl x509 -pubkey -noout 2>/dev/null | spki
}
mint() { ./poc.sh mint "$@"; }

echo "client address as the gate sees it: $MY_IP (connecting to $CONNECT_IP:$PORT)"

echo "== gate hostname: no token without passing the challenge"
page=$("${CURL[@]}" -D - "https://$GATE$URLPORT/some/path")
if grep -q 'anubis_challenge' <<<"$page" && ! grep -qi '^location:' <<<"$page"; then
	ok "plain curl gets the challenge page, no redirect, no token"
else bad "curl was not challenged" "$(head -5 <<<"$page")"; fi
grep -q '"algorithm":"argon2id"' <<<"$page" && ok "challenge is the memory-hard argon2id type" ||
	bad "challenge algorithm is not argon2id"
grep -qi 'x-gate-auth' <<<"$page" && bad "challenge page mentions the gate's internal header" ||
	ok "challenge page does not echo the gate's internal header"
out=$("${CURL[@]}" -D - -A 'Mozilla/5.0 Firefox/140.0' "https://$GATE$URLPORT/")
if grep -q 'anubis_challenge' <<<"$out" && ! grep -qi '^location:' <<<"$out"; then
	ok "browser User-Agent is challenged too"
else bad "browser User-Agent was not challenged" "$(head -5 <<<"$out")"; fi

# Another process on this host talking to the mint endpoint directly.
out=$(curl -sS -m 5 -o /dev/null -D - -H 'X-Real-Ip: 203.0.113.77' "http://$MINT_ADDR/x" 2>&1)
if grep -q '^HTTP/1.1 403' <<<"$out" && ! grep -qi '^location:' <<<"$out"; then
	ok "mint endpoint refuses a direct local request (only the gate's own proxy may mint)"
else bad "mint endpoint answered a direct local request" "$(head -3 <<<"$out")"; fi

# Anubis's pass-challenge endpoint must not redirect off-site.
id=$(grep -oP '"id":"\K[^"]+' <<<"$page" | head -1)
out=$("${CURL[@]}" -D - -o /dev/null -A "e2e-redirect-probe-$RANDOM" \
	"https://$GATE$URLPORT/.within.website/x/cmd/anubis/api/pass-challenge?id=$id&redir=https%3A%2F%2Fevil.example%2Fphish")
if [[ -n $id ]] && grep -q '^HTTP/' <<<"$out" && ! grep -qi '^location:.*evil\.example' <<<"$out"; then
	ok "gate hostname is not an open redirect ($(head -1 <<<"$out" | tr -d '\r'))"
else bad "pass-challenge redirected to a foreign site" "$(grep -i '^location:' <<<"$out")"; fi

echo "== valid token in the SNI: passed through to the backend"
T=$(mint -ip "$MY_IP")
out=$("${CURL[@]}" "https://$T.$APP$URLPORT/x?y=1" 2>&1)
grep -q 'Hello from the backend' <<<"$out" && ok "token signed for $MY_IP reaches the backend, cert verifies" ||
	bad "valid token did not reach the backend" "$out"

echo "== everything else: refused before the backend is contacted"
passes_before=$(gate_log PASS) rejects_before=$(gate_log REJECT)
flip() { local s=$1 c=${1:10:1}; [[ $c == a ]] && c=b || c=a; echo "${s:0:10}$c${s:11}"; }
tried=()
refused() { # description, hostname
	tried+=("$2")
	local out
	out=$("${CURL[@]}" "https://$2$URLPORT/" 2>&1)
	if [[ $? -eq 35 ]] && grep -q 'unrecognized name' <<<"$out"; then ok "$1"; else bad "$1" "$out"; fi
}
refused "random 32-char label" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.$APP"
refused "valid token with one character changed" "$(flip "$T").$APP"
refused "expired token" "$(mint -ip "$MY_IP" -ttl -1m).$APP"
refused "token minted for another client address" "$(mint -ip 203.0.113.7).$APP"
refused "valid token as a deeper subdomain" "x.$T.$APP"
refused "bare app name without token" "$APP"
refused "short label" "www.$APP"
refused "unrelated name" "unrelated.invalid"

out=$(openssl s_client -connect "$CONNECT_IP:$PORT" -noservername </dev/null 2>&1)
grep -q 'unrecognized name' <<<"$out" && ok "ClientHello without SNI" || bad "ClientHello without SNI" "$(tail -3 <<<"$out")"
n=$((${#tried[@]} + 1))

out=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$CONNECT_IP:$PORT/" 2>&1)
[[ $out == 000 ]] && ok "plain HTTP on the TLS port is dropped" || bad "plain HTTP on the TLS port got an answer" "$out"

sleep 0.5
rejected=$(($(gate_log REJECT) - rejects_before)) passed=$(($(gate_log PASS) - passes_before))
[[ $rejected == "$n" && $passed == 0 ]] && ok "gate rejected all $n and opened no backend connection for them" ||
	bad "gate logged $rejected rejections (expected $n) and $passed passes (expected 0)"
backend_log=$(podman logs "poc-backend$SFX" 2>&1)
seen=0
for h in "${tried[@]}"; do
	grep -qF -e "\"host\":\"$h\"" -e "\"host\":\"$h:" <<<"$backend_log" && seen=$((seen + 1))
done
grep -qF "\"host\":\"$T.$APP" <<<"$backend_log" || bad "backend access log is not readable (valid request missing)"
[[ $seen == 0 ]] && ok "backend access log has none of the ${#tried[@]} refused hostnames" ||
	bad "backend access log contains $seen of the refused hostnames"

echo "== end-to-end: whose key answers the handshake"
key=$(openssl pkey -in "$BACKEND_KEY" -pubout 2>/dev/null | spki)
tok=$(served_spki "$T.$APP")
gate=$(served_spki "$GATE")
[[ -n $key && -n $tok && $tok == "$key" ]] && ok "token hostname is answered with the backend's private key (SPKI ${tok:0:16}…)" ||
	bad "token hostname served key '$tok', backend key is '$key'"
[[ -n $key && -n $gate && $gate != "$key" ]] && ok "gate hostname uses a different key (SPKI ${gate:0:16}…)" ||
	bad "gate hostname key: '$gate'"
certdir=$(dirname "$BACKEND_KEY")
mounts() { podman inspect "$1$SFX" --format '{{range .Mounts}}{{.Source}} {{end}}'; }
if grep -q "$certdir" <<<"$(mounts poc-backend)" &&
	! grep -qE "backend|localca/ca" <<<"$(mounts poc-gate) $(mounts poc-anubis)"; then
	ok "only the backend container mounts the backend key; gate mounts: $(mounts poc-gate | sed "s|$L/||g")"
else bad "unexpected mounts" "gate: $(mounts poc-gate) anubis: $(mounts poc-anubis)"; fi

echo "== gate fails loudly"
# A second gate whose mint port is already taken must exit, not linger half-working.
mkdir -p "$L/tmp-acme"
out=$(KEY_FILE=$L/secrets/hmac.key GATE_HOST=x.test APP_SUFFIX=.y.test LISTEN=127.0.0.1:0 HTTP_LISTEN='' \
	MINT_LISTEN=$MINT_ADDR ACME_CACHE=$L/tmp-acme timeout 5 "$L/bin/gate" 2>&1)
rc=$?
[[ $rc == 1 ]] && grep -q 'address already in use' <<<"$out" && ok "gate exits with the bind error when a port is taken" ||
	bad "gate did not exit on a taken port (rc=$rc)" "$(tail -2 <<<"$out")"

echo
echo "$pass passed, $fail failed"
exit $((fail > 0))
