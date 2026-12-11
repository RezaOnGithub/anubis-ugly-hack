# Anubis in front of a backend, without terminating the backend's TLS

> [!WARNING]
>
> <table>
>   <tr>
>     <td width="160" align="center" valign="middle">
>       <img src="./docs/drain.svg" width="140" alt="Warning sign showing a drainage pipe discharging water">
>     </td>
>     <td valign="middle">
>       <p><strong>Vibeslop PoC.</strong> I believe there is some value to owning your own hardware but that's a difficult proposition given the current weather. This prototype demonstrates a simple anti-bot gate where TLS to the actual backend is not terminated at some middlebox. Why? No specific usecase, but I find it <strong>absurd</strong> that it's this difficult to have an encrypted connection that has some anti-DDoS measures built-in. <strong>This is a reaction to the modern over-reliance on Cloudflare;</strong> there must be a better, more independent way.</p><p>This is an ugly hack I will attribute to GPT 5.6 Sol, re-implemented and tested by Claude Fable 5.2.</p>
>     </td>
>   </tr>
> </table>

A proof of concept. A middle VPS puts an [Anubis](https://github.com/TecharoHQ/anubis)
challenge in front of a backend, but the backend's TLS sessions end at the backend. The VPS
never has a certificate or key for the hostnames the application is served on.

The one thing a browser lets a site choose in its ClientHello is the server name. So the proof
that a client passed the challenge is carried in the hostname.

![Two connections: the gate connection's TLS ends at the VPS, the app connection's TLS passes through it to the backend](docs/flow.svg)

1. The client opens `https://gate.example.com/some/path`. The gate terminates TLS with its own
   certificate for that one name and proxies to Anubis.
2. Anubis runs its challenge (memory-hard `argon2id`, see `anubis/policy.yaml`). Its `TARGET` is the
   gate's mint endpoint, so Anubis forwards a request there only after the challenge is passed.
3. The mint endpoint answers `302 https://<token>.app.example.com/some/path`.
4. The client connects again. The gate reads the ClientHello, checks the token in the SNI, and
   copies the TCP stream to the backend, ClientHello included. The backend does the handshake.
5. Any other name (forged, expired, minted for another address, no SNI) gets a fatal
   `unrecognized_name` alert. The backend is not contacted.

Two details keep the gate side honest:

- The mint endpoint listens on loopback, but loopback is open to every process on the VPS. So the
  gate adds a secret header to what it proxies to Anubis, and the mint endpoint refuses requests
  without it. A token can only be minted for a request that came in through the gate, with the
  client address the gate itself recorded.
- Anubis runs with `REDIRECT_DOMAINS` set to the gate hostname. Without it, Anubis's
  `pass-challenge` endpoint redirects to any URL given in `redir`, which would make the gate
  hostname an open redirect.

## The token

![The token is the first label of the server name in the plaintext ClientHello: base32 of an expiry and an HMAC](docs/token.svg)

One DNS label, 32 characters: `base32(expiry ‖ HMAC-SHA256(key, "sni-gate-v1" ‖ expiry ‖ client)[:16])`.

- `expiry` is a 32-bit Unix time (`TOKEN_TTL`, default 1 h).
- `client` is the IPv4 address or IPv6 /64 the gate saw (`BIND_IP=false` turns this off). The
  token is public by nature — SNI is sent in clear — so it is bound to the address that earned it.
- Verification needs only the SNI, the socket's peer address and the key: the gate keeps no state.
- The gate sets a `gate_token` cookie on its own hostname and hands the same token out again while
  more than half its lifetime remains, so a returning client stays on the same web origin.

## Why it works

None of the parts is unusual. What is unusual is how they are combined, so here is the reasoning
behind each trick.

### A hostname is a free data channel

A wildcard `A` record makes every label under `app.example.com` resolve to the VPS, and a wildcard
certificate makes every such label valid for the backend. Neither has to know a token in advance.
The leftmost label is therefore up to 63 characters that a site can make an unmodified browser
send, with nothing more than a redirect. And the browser sends it in the ClientHello, in clear,
before any encryption exists. That is the one place a middlebox can read it without holding a key.

### The decision is made before TLS exists

The gate reads the ClientHello, decides, and then forwards those same bytes to the backend and
copies everything after them. The handshake that follows is between the browser and the backend.
Both sides authenticate the handshake transcript, which includes the ClientHello, so the gate
cannot have changed a byte without the handshake failing. It never holds a session key.

This also explains the bluntest limitation. For a token hostname the gate has no certificate, so
it cannot say anything a browser will show: no redirect, no error page. The only thing it can
legitimately send is a plaintext TLS alert.

### One address, two TLS endpoints

`gate.example.com` and every token hostname resolve to the same address. The SNI decides which
handshake the connection gets: the gate's own, or the backend's. The two certificates cannot
overlap. A wildcard matches exactly one label, so `*.app.example.com` does not cover
`gate.example.com`, `app.example.com` itself, or `a.b.app.example.com`. Keeping the gate and the
tokens in separate subtrees is also what lets a CAA record apply to the tokens only (below).

### Anubis guards a site that is one redirect

Anubis runs unmodified. It is told that the site it protects is the gate's mint endpoint, and that
"site" answers every URL with a redirect to a freshly signed token hostname. Passing the challenge
is the only way to reach the redirect. Anubis's own cookie then lets a returning visitor skip the
challenge and be redirected at once.

### The check needs no state

The token is a MAC over an expiry and the client's address. The gate can verify it from the SNI,
the socket's peer address and its key, so there is no session table and nothing to synchronise.
The address is part of the MAC because the SNI is public: anyone on the path can read a token, and
binding it to the address that earned it is what makes a copied token useless elsewhere.

### Who holds what

| Item | Held by | Covers | How it is obtained |
|---|---|---|---|
| Gate certificate and key | VPS | `gate.example.com` only | ACME TLS-ALPN-01, automatically, because the name points at the VPS |
| Wildcard certificate and key | Backend | `*.app.example.com` | ACME DNS-01, with a `TXT` record in the zone |
| Backend's ACME account key | Backend | — | Created when the wildcard is first ordered |
| Token signing key (HMAC) | VPS | — | Generated by `poc.sh` |
| The DNS zone | The domain's owner | everything | — |

The backend has no public DNS record at all. Only the VPS knows where it is.

## Where the trust sits

The VPS sees client addresses, the SNI (so the token), and the timing and size of ciphertext. It
can refuse or drop connections. It cannot read or alter the traffic, because it has no key for any
`*.app` name, **provided it cannot get a certificate for one.** That proviso is not met by
default, and this deployment does not meet it: the CAA record described below has not been added.

### Holding the address is enough to get a certificate, but not a wildcard

A CA issues to whoever passes one of three ACME challenges, and they prove different things:

| Challenge | Passed by | Good for |
|---|---|---|
| HTTP-01 | Answering on port 80 at the name | That exact name |
| TLS-ALPN-01 | Answering on port 443 at the name | That exact name |
| DNS-01 | Publishing a `TXT` record at `_acme-challenge.<name>` | That name, and the only way to a wildcard |

The first two are passed by whoever receives the traffic. Every token hostname points at the VPS,
so the VPS can obtain a valid certificate for any single name under `app.`, terminate TLS for it
itself, and re-encrypt towards the backend. The browser shows a normal padlock. The gate's
existing certificate is no use for this, since it names only `gate.example.com`; the VPS would ask
a CA for a new one.

It cannot obtain the wildcard, because that takes a record in a zone it does not control. The
`TXT` record used to issue the backend's wildcard is not what stands in its way: that value
answered one order from one account and is spent. What stands in its way is that only the zone's
owner can publish such a record.

### One rogue certificate is enough

"Single names only" sounds like a limit of one token. It is not, because the VPS runs the mint: it
chooses the hostname each visitor is redirected to. It can obtain a certificate for one name of
its choosing in advance and send whichever visitor it likes there.

What it cannot avoid is that the certificate appears in the public Certificate Transparency logs,
where a name the owner never issued can be noticed. That is detection after the fact.

So without a countermeasure, "the VPS cannot read the traffic" is only true of a VPS that does not
try. Moving the backend to its own machine does not change this. It keeps the backend's keys out
of reach, but the gap comes from where the names point, and they must point at the VPS.

### Closing it: a CAA record

CAA is an ordinary record in the zone, and publicly trusted CAs are required to consult it before
issuing. One record on the token namespace is enough:

```
app.example.com.  CAA 0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/<number>"
```

- `letsencrypt.org`: only this CA may issue. Every other CA must refuse.
- `validationmethods=dns-01`: only the DNS proof is accepted, which the VPS cannot give.
- `accounturi=`: only the backend's ACME account may ask. The CA assigns that URL when the account
  is registered, so the record can only be written after the wildcard has first been ordered.

A CA looks for CAA at the exact name requested and, if there is none, at each parent in turn. A
token hostname has no record of its own, so the lookup lands on `app.example.com`. The gate's name
and the apex are not under `app.`, so certificates for them are unaffected.

The record holds no secret. It works because CAs are obliged to obey it and only the zone's owner
can change it. That is also its limit:

- Whoever controls the zone can change the record or pass the DNS proof. Trust moves from "whoever
  holds the address" to "whoever holds the DNS". A DNS API key used for renewals can obtain the
  wildcard, so it belongs on the backend and never on the VPS.
- A CA that ignores CAA, by error or compromise, is not stopped. CT logs are how that would show.
- Renewals are tied to that account key and to DNS-01. Lose the key or change CA, and issuance
  fails until the record is updated.

### In this PoC

Both sides run on one machine as one user, and the backend's ACME account key sits in `.local/`
next to the gate. The separation is only by container mounts (checked by `test/e2e.sh`), and a CAA
record would demonstrate the setup rather than enforce anything. It becomes real when the backend,
its certificate key and its ACME account key are on a different machine.

## Layout

| Path | What |
|---|---|
| `gate/` | The minimal service (Go, ~500 lines): SNI router, TLS for the gate hostname (ACME), mint endpoint |
| `anubis/policy.yaml` | Challenge every request with `argon2id` |
| `backend/Caddyfile` | The stand-in backend: `*.app.example.com` with a wildcard cert from files |
| `poc.sh` | Build, run, obtain the backend cert |
| `test/e2e.sh`, `test/browser.py` | Checks: refusals and key ownership (curl/openssl), full flow (headless Chromium) |
| `docs/` | The two illustrations |
| `.local/` | Secrets and state (HMAC key, ACME accounts, certificates) |

Containers: `poc-gate` and `poc-anubis` are "the VPS" and use host networking so they see real
client addresses. `poc-backend` is isolated and published on `127.0.0.1:18443`; that loopback hop
stands in for the private link (WireGuard or similar) to a backend elsewhere.

## Running it

You need a domain whose DNS you can edit, a machine with ports 80 and 443 free and reachable,
podman, and Go. `example.com` and `203.0.113.10` stand for your domain and that machine's address.

1. **DNS.** Create `gate A 203.0.113.10` and `*.app A 203.0.113.10`.
2. **Domain for the scripts.** `.local/` is untracked and also receives keys and certificates.
   ```sh
   mkdir -p .local && echo 'DOMAIN=example.com' > .local/poc.env
   ```
3. **Backend wildcard certificate (DNS-01).** `cert-issue` registers the backend's ACME account,
   orders `*.app.example.com`, and prints a value. Publish it as `TXT` at
   `_acme-challenge.app.example.com`, check that the zone's own nameserver serves it, then finish.
   ```sh
   ./poc.sh cert-issue
   dig +short TXT _acme-challenge.app.example.com @<authoritative nameserver>
   ./poc.sh cert-finish     # certificate lands in .local/backend-certs/
   ```
   The record can be deleted afterwards. Being manual, this does not renew by itself.
4. **Start.** The gate obtains its own certificate on the first handshake for its name.
   ```sh
   ./poc.sh up
   ```
5. **Optionally add the CAA record** from the section above.
6. **Check.** `e2e.sh` runs on the VPS; `browser.py` needs Python Playwright with Chromium (adjust
   the interpreter path), or open `https://gate.example.com/` in a browser.
   ```sh
   test/e2e.sh                                                  # refusals, key ownership
   ~/.local/share/playwright-venv/bin/python test/browser.py    # full flow
   ./poc.sh down
   ```

Without DNS or public ports, a second copy runs on `127.0.0.1:8443` with a throwaway CA standing
in for Let's Encrypt. It uses its own container names (`poc-*-local`) and loopback ports, so it
can run next to the public one:

```sh
POC_LOCAL=1 ./poc.sh up
POC_LOCAL=1 test/e2e.sh
~/.local/share/playwright-venv/bin/python test/browser.py --local
POC_LOCAL=1 ./poc.sh down
```

## Questions that came up

**Why a wildcard certificate, and not a certificate per token or a private CA?**
The backend does use one Let's Encrypt wildcard; the private CA exists only in the loopback test
mode. Tokens are minted on the fly, so a certificate per token would mean an issuance per visitor:
seconds of delay, CA rate limits, and every token hostname published in the CT logs. A private CA
would mean a browser warning for every visitor. The wildcard also happens to be the one
certificate the VPS cannot obtain for itself.

**Could an existing proxy replace the gate?**
Traefik (checked against v3.8) can do the parts around the token check: SNI routing with TLS
passthrough, the gate hostname with ACME, PROXY protocol to the backend. It has no place to run
the check itself; its TCP middlewares are `InFlightConn` and `IPAllowList`, and plugins cover HTTP
middleware and providers. HAProxy with Lua, or nginx's stream module with njs, can read the SNI
before the handshake and should be able to do the check. Neither was tried.

## Limitations

- **An expired or invalid token is a TLS error, not a redirect**, for the reason given under
  "The decision is made before TLS exists". A long-lived tab eventually breaks
  until the user goes back to the gate. Fixing this needs help from the backend side (for
  example the application sending users back to the gate before expiry).
- **Each token is its own web origin.** localStorage, IndexedDB and host-only cookies do not carry
  over to the next token. Cookies the backend sets with `Domain=app.example.com` do, since every token
  hostname is under that name, so a login session can survive a token change. The sticky cookie
  and a longer `TOKEN_TTL` reduce how often the origin changes.
- **The token is checked when the connection opens**, not afterwards. A connection opened just
  before expiry lives on.
- **The token is visible on the wire** (SNI). Address binding and expiry are what limit its value
  to an eavesdropper. Encrypted ClientHello cannot be used: the gate must read the name.
- **TCP only.** No HTTP/3; the backend must not advertise it.
- **The backend does not learn the client's address.** The encryption is end to end but the TCP
  connection is not: the gate opens its own connection to the backend, so every visitor appears to
  come from the VPS. Logs, per-address rate limits and allowlists on the backend all see one
  address. The gate cannot add an `X-Forwarded-For` header because it cannot see inside the TLS.
  The fix is PROXY protocol (one plaintext line with the client address ahead of the ClientHello,
  which Caddy can read); it is not implemented.
- Clients behind NAT that changes their public address between the two connections are refused
  with `BIND_IP=true`.
