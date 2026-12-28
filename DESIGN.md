# Containment design

v1 wraps stock ARTEX. We cannot patch its image or hook its sockets, so containment has to be imposed from outside the process, and the operator has to stand it up from one manifest.

## The two forks

**Interception.** One `gate` container owns the engagement's network namespace. ARTEX and Postgres join it with `network_mode: service:gate`, and ARTEX drops every capability, so it cannot edit the nft tables or open raw sockets. Inside the namespace nftables does three things.

- Every new TCP flow to a governed `(ip, port)` is redirected to a local proxy. Governed means the pinned address of a `scope.app` host on its ports (80 and 443, or the one in `host:port`).
- Port-53 traffic to any resolver is redirected to a resolver that answers only pinned names.
- Everything else is held to the manifest allowlist, and every allow or drop is logged through nflog. Before any allow, a never-list is dropped for every uid: loopback, link-local (cloud metadata), 0.0.0.0/8, multicast, broadcast, Docker's default gateway and the engagement's own egress gateway. All UDP leaving the namespace is dropped too. Port 53 is the one exception, and only because nat sends it to the local resolver that answers pinned names.

The proxy peeks the ClientHello without consuming it. It terminates TLS only for `scope.app` hosts, with a per-engagement CA that is name-constrained to those hosts and expires with the time box, so it can read the request line and apply `path_deny` and `method_deny`. Other allowed hosts, including the LLM endpoint and OSINT sources, are spliced by SNI and pin and are never terminated. The LLM key and prompts never sit in the proxy, and port scans against in-scope addresses still see real port states. The CA is a read-only bind-mount over the image's trust-bundle paths. That is runtime configuration of a stock image, not an edit of it. The proxy's own upstream sockets are held to the same allowlist by uid, so the allowlist binds the proxy too.

**Sequence ownership.** `seq` is the one real shared invariant: the oracle orders by `(run_id, seq)`. Everything else is separated. Each producer has its own unix socket, mounted only into its container, with a grant of the `(event type, actor)` pairs it may submit. A producer sends an `EventDraft`, which has no field for `seq`, `run_id`, `event_id` or `ts`. One writer process, the only importer of `stream.events.Emitter`, stamps drafts in arrival order, fsyncs once per batch, and acks. A producer acts only after its ack, so the proxy forwards a request only after its decision has a `seq`. A sink failure is permanent: the writer stops, and every producer's next submit fails. The proxy refuses the request, and three consecutive failures halt the gate.

## The egress network

Stock ARTEX in `required` mode does not run commands in its own container. Its runner starts one worker and one egress proxy per task, and the proxy dials out on a Docker network named by `ARTEX_EGRESS_NET`. The runner creates that network only if it is missing and never checks or changes one that exists. So compose creates it first, and the gate is its router.

Three Docker networks belong to an engagement, all addressed from a digest of the engagement id (`compose/topology.py`).

- `wan` is the gate's world leg, with `gw_priority 100` so the default route leaves there.
- `egress` is not internal and has `inhibit_ipv4=true`, so the host never owns an address on it. The gate claims the gateway address on it (the router address) at every start, found by subnet, not by interface name. The runner starts each task proxy on it with `ARTEX_TASK_DNS` set to the router address.
- `runner` is internal. It holds the runner and the gate. The panel shares the gate's namespace, so it reaches the runner at an address on this network.

The gate does not route. `ip_forward` is 0. Inside its namespace nft redirects what a task proxy sends to the router address: DNS to the pinned resolver, every TCP connection to the scope proxy, which recovers the original destination with `SO_ORIGINAL_DST`. Anything else is logged and dropped in prerouting, before the kernel drops it unlogged. The rules match the egress subnet and never an interface name. The scope proxy and the pinned resolver listen on loopback for the panel and on the gate's egress address for task proxies. Both paths run the same `ScopePlan` and the same single-writer audit stream. A `scope.decision` carries a `source`, `local` for the panel or the task proxy's address, taken from the peer address of the accepted connection or from the nflog source for packets. The never-list refuses the gate's own ports and addresses to a task proxy, which the runner already puts in each proxy's `ARTEX_NEVER_CIDRS`.

Hardening on main stays as it was: the mark exemption, the fail-closed halts (and the deny-all file now drops forwarding too), scram Postgres, the never-list, no engine socket on the panel, four capabilities for ARTEX. The runner is a separate container holding the engine socket as stock does, on an internal network, with `cap_drop ALL` plus `CHOWN`, a generated bearer token, and `ARTEX_LANDLOCK=required`.

One leak the gate cannot close from inside. A proxy that gained `NET_ADMIN` could address frames to the egress bridge's MAC, and the daemon host would forward them past the gate. The runner starts task proxies and workers with `CapDrop ALL` (`sandbox/docker.go:1760,1861`), so this needs a runner bug or a container escape, but a host rule closes it anyway: `DOCKER-USER -i <bridge> ! -o <bridge> -j DROP`, installed at provision and `run` and removed at teardown. The `! -o` spares frames bridged inside the egress network, which cross FORWARD on a host with `br_netfilter` loaded. That case, and Docker restarts swapping interface names, were reasoned from kernel and moby sources and not run on a rootful host. On a rootless daemon it goes in through `nsenter` into the daemon's namespace. `smoke/host-fence.sh` shows with a control that the leak exists without the rule.

## Module map

```
manifest/load.py   the one boundary parse; trusted types inside
scope/             pure: Decision, FlowVerdict, ScopePlan (network, flow, DNS and request verdicts), normalize_path, explain
audit/             EventDraft and grants, EventClient, SequencedWriter
proxy/             flow (peek, splice, terminate), http1 (strict relay), tls, dns, decisions, router (claim the egress gateway address), gate (supervisor + worker)
compose/           spec (pure renderers), topology (the three networks), lifecycle, cli, pki, secrets, image (ImageProfile), effects (Docker, DNS, atomic writes)
smoke/             infra checks; netns_redirect.py runs the real ruleset without Docker
```

Scope exists as two things: the manifest, and the `ScopePlan` compiled from it. The nft ruleset, the proxy, DNS and `scope explain` read that one plan, so there is no second list to keep in sync. Every `rule` in a decision is a JSON pointer into the manifest, or a `builtin:` or `app:` id.

Import direction is tested: `scope` imports nothing but `manifest`, `proxy` and `compose` never import each other, and only `audit/writer.py` imports `Emitter`.

## Decisions that are easy to get wrong

- **Path scope is a security surface.** `normalize_path` decodes percent-encoding to a fixpoint (more than three rounds is ambiguous), folds `\` to `/`, strips `;params`, resolves `..`, folds Unicode and case, and refuses NUL, overlong UTF-8, encoded query delimiters, any `%u` escape and any `#`. Any ambiguity blocks. A table test has one row per bypass.
- **The proxy forwards the path it judged.** `forward_target` re-encodes the decided segments (case kept, query untouched) and the proxy sends that instead of the client's bytes, so a backend that reads `..;`, `..\` or `..%5c` differently from the proxy never sees them. The cost is that the upstream gets a canonical path: `;params` are dropped and encoded slashes become slashes. A seeded property test checks that no lenient reading of a forwarded path reaches a denied one.
- **Method overrides** are read from three headers and from `_method` and `_http_method` in the query, and checked against `method_deny`. That is best effort: a framework with another override name is not covered.
- **Chunked trailers are read, bounded and dropped.** The upstream gets `0\r\n\r\n` and nothing after it.
- **The never-list lives in the plan.** `compile_plan` refuses a pin or allow entry that overlaps it, the nft ruleset drops it before any allow, the proxy refuses to dial it, and the gate refuses a plan that lacks it. A socket carrying the proxy mark also cannot open new loopback connections, since its only legitimate peers are real addresses.
- **Deny hostnames are pinned too.** They resolve once at provision, and their addresses become deny networks. An address an app host shares is left to the proxy, which refuses the name by Host and SNI. An address shared with another allowed host is a compile error. A deny name that does not resolve is enforced by name only.
- **ARTEX is configured from outside.** The renderer pins its uid with `user:`, sets `ARTEX_SANDBOX=required` and `ARTEX_TURBO=off` after the profile's env, and refuses a profile that sets either or any key off the allowlists in `compose/image.py`. The `ARTEX_TURBO` setting has no effect (see Risks and open items). ARTEX connects to Postgres as `artex_app`, a role that owns its database and nothing cluster-wide. The superuser password is in `postgres.env` only.
- **Provision binds the manifest first.** `state.json` (phase `provisioning`) is written before `pins.json`, so a crash cannot reopen the engagement to a different manifest.
- **Teardown closes, copies, then removes.** It closes an open run with `torn_down`, copies evidence after `docker down`, never overwrites evidence already in the destination, and fails loudly, naming what remains, if the tree cannot be removed.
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
| nft redirect forcing a different-uid client through the proxy, proxy-mark exemption and a forged proxy uid, DNS redirect, selective splice, audit stream, UDP drop, deny-hostname address drop, marked sockets blocked from loopback | `smoke/netns_redirect.py`, here (rootless namespaces, not Docker) |
| Lifecycle crash, teardown and secret-permission cases | unit tests with a fake Docker, here |
| Compose bring-up, healthchecks, gate image build, forced egress, ulogd network-layer logging, the started ARTEX container's uid and capability set, a forged proxy uid inside it, kill switch (including a task worker), teardown | `smoke/*.sh` against `smoke/lab` on rootless Docker 29.10, all pass |
| A stand-in on the egress network reaches the target only through the gate, scoped and audited under its own address, with UDP, ICMP and the gate's console port refused and a control with no gate | `smoke/egress-topology.sh`, rootless Docker |
| The host fence: hostile frames addressed to the bridge MAC are forwarded without the rule and dropped with it | `smoke/host-fence.sh`, rootless Docker |
| The real ARTEX in `required` mode: panel connects to its runner, `POST /api/tasks` returns 201, a worker's traffic goes worker, task proxy, gate, target, with path scope, an address the manifest refuses, DNS and the source address in the audit; the runner leaves the pre-made network untouched | `smoke/task-egress.sh`, rootless Docker |
| CA trust against the real ARTEX image | `smoke/ca-trust.sh` (curl, Python), then ARTEX's own Go client and `httpx` by hand. Chromium does not trust it |
| The real image booting under containment, its migrations as `artex_app`, its task API | by hand on that host, see the open items below |

Network-layer decisions are logged after the fact, from nflog through ulogd. That is the one place log-before-act cannot hold, since the packet is already on the wire when the log line arrives. A failed submit there halts the gate, and so do three ulogd records the parser cannot read, so a renamed field cannot blind the stream. Ulogd 2.0.8 in the gate image names its fields `dest_ip` and `dest_port`, and the parser reads those. `tests/golden/ulogd-2.0.8-records.jsonl` holds records captured from it, block and allow. The writer accepts decisions only inside an open run, so the gate also halts on the first DNS query or packet sent before `artex run` opens one. The smoke gates open a run first.

## Risks and open items

- **ARTEX trusts the bind-mounted bundle, except in a browser.** ARTEX's own Go client fetched `https://app.lab.test/` through the proxy during task seeding with no certificate error, and `httpx` from the image did the same. The Go client then rejected the stand-in LLM endpoint's certificate, which is not in the bundle, so the bundle is the store it reads. The image's Chromium (Playwright) fails with `ERR_CERT_AUTHORITY_INVALID`, most likely because it reads an NSS database that the bundle overlay does not reach. Browser tools cannot load a `scope.app` HTTPS host until the profile can install the CA there.
- **`host:port` in `scope.app[].host`** is read from the existing string. The schema is unchanged.
- **`NET_RAW` and `NET_ADMIN` are refused in `cap_add`.** Either lets a process set `SO_MARK` (since Linux 5.17 `NET_RAW` is enough), and the ruleset exempts a flow from the redirect by that mark. `AF_PACKET` would also bypass netfilter. A host-level fence would still be the follow-up for a build that needs raw sockets.
- **The proxy exemption is a packet mark, not a uid.** The ARTEX container runs as root with `CAP_SETUID`, so a process in it can become uid 65500 and would have inherited a uid-keyed exemption. The worker sets `SO_MARK` on every upstream socket, which needs `CAP_NET_ADMIN`; the ARTEX container has none. A process that becomes 65500 in ARTEX is an ordinary client, redirected to the proxy and scoped. The price is that the worker holds `CAP_NET_ADMIN` as its one ambient capability, so a compromised worker could edit the ruleset, where before it could not. Closing that means moving socket creation into the supervisor and passing the descriptors over a unix socket, so the worker holds no capability.
- **Path and method scope cover only pinned `scope.app` hosts on their governed ports.** Another address or port inside an allowed `scope.network` range is allowed at the network layer and logged there, with no path or method scope. Provision prints a warning naming every allowed target network wider than the app hosts.
- **Turbo is not an environment switch.** A task created through the API on the real image has `turbo = true` in the database, with `ARTEX_TURBO=off` set, while the column default is false. The variable is a no-op, so ARTEX's internal auto-approval is effectively on. v1 is contain-only here: the scope gate (T1) and the Docker-API broker (T2) are the control, not ARTEX's approval step (residual risk 3 in `docs/UPSTREAM-AUDIT.md`). A database trigger is not a fix, because its owner `artex_app` could drop it.
- **`ARTEX_SANDBOX=required` runs tasks, through the gate.** The panel connects to the runner and `POST /api/tasks` returns 201. A task's egress traverses the gate and is scoped and audited (see the checks table). What is not shown is a model-driven agent loop: no stand-in LLM issues tool calls, so `smoke/task-egress.sh` sends the commands through the runner's exec API as the panel does.
- **HTTPS from a task worker needs the engagement CA in the worker.** The CA bind-mount covers the panel container only. A worker has the stock trust store, so a TLS client in it that reaches a `scope.app` host should fail the handshake and the gate should log `app:tls_intercept_failed`. This was not run from a worker. Plain HTTP is what `smoke/task-egress.sh` checks, and spliced hosts need no CA. The runner can mount a CA only through its capture path, which this design leaves off.
- **Task proxies share one bridge.** They can see each other, and enabling `enable_icc=false` would also cut their route to the gate. Each is still redirected and scoped on its own.
- **The audit has the task proxy's address, not its task.** The mapping from address to task id sits in Docker labels, which are not part of the stream. A reader of the evidence alone cannot tell two tasks apart beyond "a different source".
- **The runner holds the engine socket**, as stock does. It can start containers anywhere on the host. Its only network is the internal `runner` one, and its token is required, but a compromised runner is a compromised daemon.
- **Panel to runner traffic is allowed and not logged.** It is one TCP port, to one address, authenticated by token.
- **Forwarded-packet drops are rate limited** to 20 a second with a burst of 50, so a flood from a task proxy is counted in part.
- **The host fence needs privilege on a rootful host** (`iptables` as root). A rootless daemon needs `nsenter` and `/run/user/<uid>/dockerd-rootless/child_pid`. If neither is available, provision fails rather than skipping the fence.
- **The profile's `runner_image`, `worker_image` and `egress_proxy_image` are image IDs of local builds** of the audited commit. A registry push would give digests.
- **`artex stop` leaves task proxies and workers running** with the gate down. They have no egress, since the gate is their only route. `teardown` removes them.
- **The Postgres role is verified, and the image's default authentication was not safe.** ARTEX's migrations ran as `artex_app` (81 tables, all owned by it, only `plpgsql` installed, no superuser needed). The official Postgres image trusts loopback connections, and Postgres shares ARTEX's namespace, so any agent command could log in as the superuser with no password. Postgres now starts with `-c hba_file=` pointing at a rendered scram-only file bound read-only, so a data volume first initialised under `trust` is refused too. `POSTGRES_INITDB_ARGS` stays so a fresh `initdb` and the init scripts also use scram. `smoke/bringup.sh` asserts that both roles are refused without a password.
- **ARTEX runs as root with four capabilities.** The server drops agent processes to uid 10001 and refuses to start unless it can, so its profile sets `uid: 0` and `cap_add: [CHOWN, FOWNER, SETGID, SETUID]`. From inside the ARTEX container, root and uid 10001 both fail to reach a non-allowlisted address, the metadata address, Docker's gateway or the egress gateway, and neither can open a raw or packet socket.
- **A TLS 1.3 client that distrusts the CA is logged as `builtin:http_malformed`**, not `app:tls_intercept_failed`. That fits a TLS 1.3 server finishing its handshake before the client's alert arrives. `smoke/ca-trust.sh` counts both.
- **`artex run` does not notice an ARTEX crash loop.** ARTEX's own start script restarts it, so the container stays running. With the original profile ARTEX restarted every few seconds while `run` kept waiting.
- **`artex stop` from another shell makes the waiting `artex run` fail.** `stop` closes the run, and `run` then tries to close it again and exits 2 with `no open run`. Egress is already deny-all by then.
- **Other host addresses.** The never-list covers Docker's default gateway and the engagement's own egress subnet. A host with other interface addresses or custom bridges reaches them through the gateway, subject to the host firewall. Add them to `compose/lifecycle.py` as reserved networks if the host has any.
- **Unacked events can persist in the local file.** If a write or fsync fails after some bytes landed, the file can hold an event no producer was told about. The writer stops and every producer's next submit fails, so the gate still fails closed. The hash chain and off-host shipping round closes the gap, and until then the file is the only copy and teardown keeps it.
- **IPv4 only.** An IPv6 scope entry is a compile error, and IPv6 is disabled in the namespace.
- **HTTP/1.1 only** on the intercepted leg. A target that serves only h2 breaks.
- **A killed `artex run` leaves the run open.** `artex stop` closes it.
- **`budgets.tokens`, `budgets.spend_usd` and `noise_ceiling` are advisory.** Nothing enforces them, and `artex provision` warns when one is above 0. `artex run` stops ARTEX after `wall_clock_h` or at the end of `time_box`.
- **No event type** exists for a `noise_ceiling` breach or an audit gap. The hash chain and off-host shipping land later behind the same socket protocol.
- Docker daemon and host root are trusted.
