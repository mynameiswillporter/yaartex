# Containment design

v1 wraps stock ARTEX. We cannot patch its image or hook its sockets, so containment has to be imposed from outside the process, and the operator has to stand it up from one manifest.

## The two forks

**Interception.** One `gate` container owns the engagement's network namespace. ARTEX and Postgres join it with `network_mode: service:gate`, and ARTEX drops every capability, so it cannot edit the nft tables or open raw sockets. Inside the namespace nftables does three things.

- Every new TCP flow to a governed `(ip, port)` is redirected to a local proxy. Governed means the pinned address of a `scope.app` host on its ports (80 and 443, or the one in `host:port`).
- Port-53 traffic to any resolver is redirected to a resolver that answers only pinned names.
- Everything else is held to the manifest allowlist, and every allow or drop is logged through nflog.

The proxy peeks the ClientHello without consuming it. It terminates TLS only for `scope.app` hosts, with a per-engagement CA that is name-constrained to those hosts and expires with the time box, so it can read the request line and apply `path_deny` and `method_deny`. Other allowed hosts, including the LLM endpoint and OSINT sources, are spliced by SNI and pin and are never terminated. The LLM key and prompts never sit in the proxy, and port scans against in-scope addresses still see real port states. The CA is a read-only bind-mount over the image's trust-bundle paths. That is runtime configuration of a stock image, not an edit of it. The proxy's own upstream sockets are held to the same allowlist by uid, so the allowlist binds the proxy too.

**Sequence ownership.** `seq` is the one real shared invariant: the oracle orders by `(run_id, seq)`. Everything else is separated. Each producer has its own unix socket, mounted only into its container, with a grant of the `(event type, actor)` pairs it may submit. A producer sends an `EventDraft`, which has no field for `seq`, `run_id`, `event_id` or `ts`. One writer process, the only importer of `stream.events.Emitter`, stamps drafts in arrival order, fsyncs once per batch, and acks. A producer acts only after its ack, so the proxy forwards a request only after its decision has a `seq`. A sink failure is permanent: the writer stops, and every producer's next submit fails. The proxy refuses the request, and three consecutive failures halt the gate.

## Module map

```
manifest/load.py   the one boundary parse; trusted types inside
scope/             pure: Decision, FlowVerdict, ScopePlan (network, flow, DNS and request verdicts), normalize_path, explain
audit/             EventDraft and grants, EventClient, SequencedWriter
proxy/             flow (peek, splice, terminate), http1 (strict relay), tls, dns, decisions, gate (supervisor + worker)
compose/           spec (pure renderers), lifecycle, cli, pki, secrets, image (ImageProfile), effects (Docker, DNS, atomic writes)
smoke/             infra checks; netns_redirect.py runs the real ruleset without Docker
```

Scope exists as two things: the manifest, and the `ScopePlan` compiled from it. The nft ruleset, the proxy, DNS and `scope explain` read that one plan, so there is no second list to keep in sync. Every `rule` in a decision is a JSON pointer into the manifest, or a `builtin:` or `app:` id.

Import direction is tested: `scope` imports nothing but `manifest`, `proxy` and `compose` never import each other, and only `audit/writer.py` imports `Emitter`.

## Decisions that are easy to get wrong

- **Path scope is a security surface.** `normalize_path` decodes percent-encoding to a fixpoint (more than three rounds is ambiguous), folds `\` to `/`, strips `;params`, resolves `..`, folds Unicode and case, and refuses NUL, overlong UTF-8 and encoded query delimiters. Any ambiguity blocks. A table test has one row per bypass.
- **HTTP parsing is strict and stdlib.** `h11` was not installable where this was built (PEP 668). The parser refuses ambiguous framing instead of repairing it: both `Content-Length` and `Transfer-Encoding`, duplicates, obsolete folding, bare LF, `Upgrade`, `CONNECT`, absolute-form with a different host. `Host` must equal the SNI. Each connection carries one request and the proxy forwards only the bytes that request's framing covers, so a pipelined second request never reaches the target.
- **A TLS client that does not trust the CA fails closed.** The failed handshake is logged as a block with rule `app:tls_intercept_failed`.
- **Unknown SNI on a governed address is refused**, not spliced, or a second vhost on the same address would dodge path scope.
- **The gate refuses a plan for another manifest.** The proxy and `open_run` both compare the manifest digest.
- **Teardown refuses without `--evidence-dir`.** Until off-host shipping exists, the local audit file is the only copy.
- **Pins are frozen at first provision.** A DNS or CDN change cannot move the target mid-engagement.
- **The CA key never enters a container.** Leaf certificates are minted at provision.

## What was checked where

| Check | Where it ran |
| --- | --- |
| Scope decisions, path bypass table, compile refusals, wire round trip | unit tests, here |
| Audit socket round trip, group commit, grants, fail-closed on write and fsync failure, digest refusal | unit tests, here |
| Proxy decisions and the plain-HTTP relay against a local `http.server`, smuggling rows, audit-down refusal | unit tests, here |
| TLS termination, `tls_intercept_failed`, Host != SNI, with a real openssl CA and leaf on loopback | unit tests, here |
| `scope explain` equals the live proxy decision | parity test, here |
| Rendered compose and nft goldens, and the ruleset loading into a kernel | unit tests, here (rootless network namespace) |
| nft redirect forcing a different-uid client through the proxy, uid exemption, DNS redirect, selective splice, audit stream | `smoke/netns_redirect.py`, here (rootless namespaces, not Docker) |
| Compose bring-up, healthchecks, gate image build, ulogd network-layer logging, CA trust against the real ARTEX image, DNS behavior with Docker's resolver | `smoke/*.sh`, **not run** |

Network-layer decisions are logged after the fact, from nflog through ulogd. That is the one place log-before-act cannot hold, since the packet is already on the wire when the log line arrives. A failed submit there halts the gate. The ulogd JSON field names are accepted in both forms seen in the wild and need confirming on the Docker host.

## Risks and open items

- **Does stock ARTEX trust a bind-mounted bundle?** If it ships its own cert store or pins, every handshake to an app host fails closed. Scope still holds, but HTTPS path and method rules are unusable for that build. `smoke/ca-trust.sh` is the first thing to run.
- **`host:port` in `scope.app[].host`** is read from the existing string. The schema is unchanged.
- **`NET_RAW`.** An `ImageProfile` can ask for it. That weakens the namespace allowlist, since `AF_PACKET` bypasses netfilter, and a host-level fence would be the follow-up.
- **ARTEX must not run as the proxy uid (65500).** The renderer refuses a profile that does.
- **IPv4 only.** An IPv6 scope entry is a compile error, and IPv6 is disabled in the namespace.
- **HTTP/1.1 only** on the intercepted leg. A target that serves only h2 breaks.
- **A killed `artex run` leaves the run open.** `artex stop` closes it.
- **No event type** exists for a `noise_ceiling` breach or an audit gap. The hash chain and off-host shipping land later behind the same socket protocol.
- Docker daemon and host root are trusted.
