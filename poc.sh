#!/usr/bin/env bash
# Driver for the PoC.
#
#   ./poc.sh up            build + start backend, anubis and gate (public :443/:80, real certs)
#   ./poc.sh down          stop and remove the three containers
#   ./poc.sh status|logs [name]
#   ./poc.sh cert-issue    backend wildcard cert, step 1: prints the DNS TXT record to create
#   ./poc.sh cert-finish   backend wildcard cert, step 2: validates and installs the cert
#   ./poc.sh mint [-ip A] [-ttl D]   print a token label signed with the real key (for tests)
#
# POC_LOCAL=1 ./poc.sh …   a second, independent copy on 127.0.0.1:8443 with a throwaway CA
#                          (containers poc-*-local): no DNS, no ACME, nothing reachable
#                          from outside, and it leaves the public stack alone.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
ROOT=$PWD
L=$ROOT/.local

# Your domain: set DOMAIN in the environment or in .local/poc.env (not tracked).
[[ -f $L/poc.env ]] && . "$L/poc.env"
DOMAIN=${DOMAIN:-example.com}
GATE_HOST=gate.$DOMAIN
APP_BASE=app.$DOMAIN            # tokens live at <token>.$APP_BASE
TOKEN_TTL=${TOKEN_TTL:-1h}
BIND_IP=${BIND_IP:-true}

ANUBIS_IMAGE=ghcr.io/techarohq/anubis:v1.29.0
ACME_IMAGE=docker.io/neilpang/acme.sh:latest
CADDY_IMAGE=docker.io/library/caddy:2
GATE_IMAGE=localhost/sni-gate:poc

# Loopback ports: on a real deployment the backend one would be the private link.
if [[ ${POC_LOCAL:-0} == 1 ]]; then
	SFX=-local
	LISTEN=127.0.0.1:8443 HTTP_LISTEN='' PUBLIC_PORT=8443
	BACKEND_ADDR=127.0.0.1:28443 ANUBIS_ADDR=127.0.0.1:28923 MINT_ADDR=127.0.0.1:28081
	METRICS_ADDR=127.0.0.1:29090
	BACKEND_CERTS=$L/localca/backend
	# Anubis compares the redirect host including a non-default port.
	REDIRECT_DOMAINS=$GATE_HOST:$PUBLIC_PORT
else
	SFX=''
	LISTEN=:443 HTTP_LISTEN=:80 PUBLIC_PORT=443
	BACKEND_ADDR=127.0.0.1:18443 ANUBIS_ADDR=127.0.0.1:18923 MINT_ADDR=127.0.0.1:18081
	METRICS_ADDR=127.0.0.1:19090
	BACKEND_CERTS=$L/backend-certs
	REDIRECT_DOMAINS=$GATE_HOST
fi

secrets() {
	mkdir -p "$L/secrets" "$L/gate-acme"
	(
		umask 077
		[[ -s $L/secrets/hmac.key ]] || openssl rand -hex 32 >"$L/secrets/hmac.key"
		[[ -s $L/secrets/anubis-ed25519.hex ]] || openssl rand -hex 32 | tr -d '\n' >"$L/secrets/anubis-ed25519.hex"
	)
}

build() {
	mkdir -p "$L/bin"
	(cd gate && CGO_ENABLED=0 go build -trimpath -o "$L/bin/gate" .)
	podman build -q -t "$GATE_IMAGE" -f gate/Containerfile "$L/bin" >/dev/null
}

# Throwaway CA with one cert for the gate and one wildcard for the backend.
local_certs() {
	local d=$L/localca
	[[ -s $d/backend/fullchain.pem ]] && return
	mkdir -p "$d/gate" "$d/backend"
	(
		umask 077
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
			-subj "/CN=PoC local CA" -keyout "$d/ca.key" -out "$d/ca.pem" 2>/dev/null
		leaf() { # dir, certname, SAN
			openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
				-subj "/CN=$3" -keyout "$1/key.pem" -out "$1/csr.pem" 2>/dev/null
			openssl x509 -req -in "$1/csr.pem" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial \
				-days 30 -extfile <(printf 'subjectAltName=DNS:%s' "$3") -out "$1/$2" 2>/dev/null
		}
		leaf "$d/gate" cert.pem "$GATE_HOST"
		leaf "$d/backend" fullchain.pem "*.$APP_BASE"
	)
	chmod 644 "$d/ca.pem"
}

up() {
	secrets
	build
	[[ ${POC_LOCAL:-0} == 1 ]] && local_certs
	[[ -s $BACKEND_CERTS/fullchain.pem && -s $BACKEND_CERTS/key.pem ]] ||
		{ echo "no backend certificate in $BACKEND_CERTS (run cert-issue / cert-finish)" >&2; exit 1; }

	# --- the backend: the only place the *.app key exists ------------------
	podman run -d --replace --name "poc-backend$SFX" \
		-p "$BACKEND_ADDR:443" \
		-e APP_WILDCARD="*.$APP_BASE" \
		-v "$ROOT/backend/Caddyfile:/etc/caddy/Caddyfile:ro" \
		-v "$BACKEND_CERTS:/certs:ro" \
		"$CADDY_IMAGE" >/dev/null

	# --- the middle VPS: anubis + gate, host network to see client addresses -
	# REDIRECT_DOMAINS: without it Anubis's pass-challenge endpoint redirects anywhere.
	podman run -d --replace --name "poc-anubis$SFX" --network host --userns keep-id \
		-e BIND="$ANUBIS_ADDR" -e METRICS_BIND="$METRICS_ADDR" \
		-e TARGET="http://$MINT_ADDR" \
		-e REDIRECT_DOMAINS="$REDIRECT_DOMAINS" \
		-e POLICY_FNAME=/cfg/policy.yaml \
		-e ED25519_PRIVATE_KEY_HEX_FILE=/cfg/ed25519.hex \
		-v "$ROOT/anubis/policy.yaml:/cfg/policy.yaml:ro" \
		-v "$L/secrets/anubis-ed25519.hex:/cfg/ed25519.hex:ro" \
		"$ANUBIS_IMAGE" >/dev/null

	local gate_tls=(-v "$L/gate-acme:/acme" -e ACME_DIRECTORY="${ACME_DIRECTORY:-}")
	if [[ ${POC_LOCAL:-0} == 1 ]]; then
		gate_tls=(-v "$L/localca/gate:/gate-cert:ro"
			-e GATE_CERT_FILE=/gate-cert/cert.pem -e GATE_KEY_FILE=/gate-cert/key.pem)
	fi
	podman run -d --replace --name "poc-gate$SFX" --network host \
		-e GATE_HOST="$GATE_HOST" -e APP_SUFFIX=".$APP_BASE" \
		-e LISTEN="$LISTEN" -e HTTP_LISTEN="$HTTP_LISTEN" -e PUBLIC_PORT="$PUBLIC_PORT" \
		-e BACKEND_ADDR="$BACKEND_ADDR" -e ANUBIS_URL="http://$ANUBIS_ADDR" -e MINT_LISTEN="$MINT_ADDR" \
		-e TOKEN_TTL="$TOKEN_TTL" -e BIND_IP="$BIND_IP" \
		-v "$L/secrets/hmac.key:/secrets/hmac.key:ro" \
		"${gate_tls[@]}" \
		"$GATE_IMAGE" >/dev/null

	sleep 1
	status
}

down() { podman rm -f -t 3 "poc-gate$SFX" "poc-anubis$SFX" "poc-backend$SFX" 2>/dev/null || true; }

status() {
	podman ps -a --filter name='^poc-' --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}'
}

acme() { mkdir -p "$L/backend-acme"; podman run --rm -v "$L/backend-acme:/acme.sh" "$ACME_IMAGE" "$@"; }
MANUAL=--yes-I-know-dns-manual-mode-enough-go-ahead-please

case ${1:-} in
up) up ;;
down) down ;;
build) build ;;
status) status ;;
logs) podman logs "${@:3}" "poc-${2:?gate|anubis|backend}$SFX" ;;
mint) shift; BIND_IP=$BIND_IP KEY_FILE=$L/secrets/hmac.key "$L/bin/gate" mint "$@" ;;
cert-issue)
	# Exits non-zero by design after printing the TXT record to create.
	acme --issue --server letsencrypt -d "*.$APP_BASE" --dns $MANUAL || true
	;;
cert-finish)
	acme --renew --server letsencrypt -d "*.$APP_BASE" --ecc $MANUAL
	mkdir -p "$L/backend-certs"
	install -m 644 "$L/backend-acme/*.${APP_BASE}_ecc/fullchain.cer" "$L/backend-certs/fullchain.pem"
	install -m 600 "$L/backend-acme/*.${APP_BASE}_ecc/*.$APP_BASE.key" "$L/backend-certs/key.pem"
	openssl x509 -in "$L/backend-certs/fullchain.pem" -noout -subject -issuer -enddate -ext subjectAltName
	;;
*) sed -n '2,12p' "$0"; exit 2 ;;
esac
