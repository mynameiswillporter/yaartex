# Upstream ARTEX due-diligence audit

This records the security review we ran on upstream ARTEX before adopting it as the
stock base that yaartex v1 wraps. It states what we read, what we found, the exact
commit we pin, the residual risks, and what the wrapper must enforce as a result. It is
a point-in-time review, not a warranty.

## Decision

Adopt ARTEX as a pinned, self-built, vendored fork. No backdoor was found. The tool is
safe to run **only inside the v1 containment boundary**, because upstream is
dangerous-by-default with fail-open hardening and a non-tamper-evident internal audit.
Those properties are the reason the wrapper exists; they are not reasons to reject the
base.

## What we pin

- ARTEX: `BaaRai/ARTEX` at commit `1a42d611f2415dbcf42896abe0bd2aab6a1568f2`. This is the
  commit we audited. It is 1,463 commits ahead of tag `v0.7.1` and 314 ahead of `v0.7.2`,
  so it is `main` past the last release. The audit maps to this exact SHA, not to a tag.
- Agent SDK: `BaaRai/Norma v0.4.14`, which `go.mod` substitutes for `Autumn-27/norma`.

We build from source and vendor dependencies. We never run a prebuilt `ghcr.io/baarai/*`
image.

## Provenance

- ARTEX is an open-source (AGPL-3.0) Go multi-agent penetration-testing tool. The original
  `Autumn-27/ARTEX` was taken down around 2026-10-08 after Google Threat Intelligence and
  the FBI reported criminal misuse. It now returns 404.
- `BaaRai/ARTEX` and `jiwoochris/artex-global` are re-uploads, not GitHub forks: GitHub
  shows no lineage (`parent: null`) to the original, so there is no platform or
  cryptographic link proving either equals the original source. `BaaRai/ARTEX` was created
  the day upstream closed and is actively maintained (~50k stars).
- Because the original is gone and BaaRai has advanced the code to v0.7.x, no
  version-matched upstream exists to diff ARTEX against. ARTEX's own tree is therefore
  trusted on a direct read, not on a diff.
- The agent SDK is different: `BaaRai/Norma` **is** a genuine fork of `Autumn-27/Norma`,
  which survives and is public. We read BaaRai's divergence against it directly.

## Method

Read-only, static. Nothing in either repo was built, installed, or executed. Clones used
`core.hooksPath=/dev/null` and no system or global git config. Eleven reviewer passes plus
a direct read of the full non-test Norma delta, across:

- Covert egress / phone-home, install / update / CI supply chain, authentication and
  credentials, dependencies, ARTEX's own containment controls, and an obfuscation sweep.
- Deep line-by-line reads of `server/`, `db/` and SQL, the web / extension / android
  clients, the offense and evidence pipeline, and every `cmd/` entrypoint plus the
  hardening, landlock, guard and sandbox code.
- External provenance checks on the one new dependency and the one new endpoint the fork
  introduced, and on the public vulnerability reports.

## Findings

### No backdoor

No covert exfiltration, no hardcoded or hidden credentials, no authentication bypass, no
remote fetch-and-execute at install or update, no obfuscated payloads, and no kill switch
or remote command channel, in either repo.

- Egress: no hardcoded collector, paste, webhook, analytics, or public-IP destination in
  the ARTEX tree. OpenTelemetry and the update check are off unless an environment variable
  is set; the update check, when on, reads only the GitHub releases API and is display-only.
- Auth: every route must declare a permission or the server refuses to start; sessions are
  Bearer-JWT against a stored row; there are no cookie or query-string tokens and no default
  or backdoor account.
- Supply chain: Dockerfile bases and release binaries are digest/sha256-pinned; npm and
  Python lockfiles are integrity-hashed with no install scripts except an opt-in frida built
  with `--ignore-scripts`.
- Data layer: all query values are placeholders; dynamic identifiers come from code
  constants or allowlists; nothing in `db/` contacts an external host.
- Clients: the web console and extension talk only to the operator's own backend; no
  analytics, beacons, or embedded keys. Android is a static APK analyzer, not a network app.

### Norma v0.4.14 delta (the one component with an upstream)

BaaRai's divergence from upstream Norma is hardening, internationalization, and features,
with no backdoor. It adds an untrusted-output boundary around tool results, makes the hook
and approval pipeline fail-closed, caps response bodies, tightens spill-file permissions,
and adds proxy / CA / redirect / dialer controls to WebFetch that the wrapper can use to
pin the agent's fetches to the scope proxy. The one new external endpoint is a `keenable.ai`
web-search backend, opt-in only.

### External pieces checked

- `keenable.ai` is a real venture-funded search-API company (Accel, reported $26M, ex-Yandex
  founders). The backend is opt-in and never the default.
- `meteorjson` is a genuine Trail of Bits fork of orjson that patches real disclosed CVEs
  (CVE-2026-111182 and related, disclosed 2026-12-10). It appears only in the optional
  `mcp-rea` image, which we do not use.
- The prompt-injection-to-RCE advisory (GHSA-9fqx-7xv3-gj58) was fixed in `v0.7.1`. Our
  pinned commit is 1,463 commits past `v0.7.1`, so it includes the fix.
- The separate target-side "hack-back" RCE has no upstream fix. Its stated root cause is the
  absence of sandboxing and per-agent scope enforcement. See the next section.

## Residual risks and what the wrapper must enforce

ARTEX is dangerous-by-default. The following are properties of upstream, not defects we can
patch away, and v1's containment is what makes them acceptable. This list is the wrapper's
security spec.

1. Reachability. With the sandbox off, or for panel-process tools, ARTEX has no built-in
   loopback / RFC1918 / `169.254.169.254` never-list and relies entirely on operator scope.
   The wrapper's network namespace, scope proxy, and DNS pinning must hard-block loopback,
   private ranges, and cloud-metadata, and must pin the connection to defeat DNS rebinding.
2. Sandbox posture. `ARTEX_SANDBOX=off` runs agent commands in the panel container; Landlock
   fails open unless set to `required`; `ARTEX_ALLOW_UNISOLATED` and a dev flag bypass the
   isolation check. The launcher must require `ARTEX_SANDBOX=required`, pin a kernel that
   supports Landlock, and refuse the bypass flags.
3. Approvals. Turbo auto-approval defaults on, the planner and main agent skip user rules,
   and an unmatched tool call is allowed. Do not rely on ARTEX's intercept for scope; the
   wrapper's boundary is the control. The wrapper force-sets `ARTEX_TURBO=off`, but the
   variable is a no-op in the pinned build. A task created on the real image has `turbo = true`,
   so treat ARTEX's internal auto-approval as on. v1 accepts this, without a fork patch, only
   because the external boundary is the control: the scope gate (T1) and the Docker-API
   broker (T2), not ARTEX's approval step.
4. Evidence integrity. ARTEX's internal audit and evidence are unsigned, unchained, and
   fail open (a tool runs even if its audit write fails), and the agent writes its own
   confidence and source labels. The off-host, single-writer, fail-closed, sequenced journal
   is the system of record, not ARTEX's events. Out-of-band and DNSLog "observed" results
   are forgeable and must be treated as non-authoritative.
5. Infrastructure. The egress proxy ships with no client auth; the runner holds
   `docker.sock`; `host-gateway` and DNS env can reach the Docker host. The wrapper owns
   egress and must not expose these.

## Adoption checklist

1. Fork at the audited SHAs: ARTEX `1a42d61`, Norma `v0.4.14`.
2. `go mod vendor` so the build never fetches Norma or anything else at build time.
3. Build from source to a fixed image; pin that digest in the manifest.
4. Disable the auto-update path and leave `ARTEX_UPDATE_CHECK` unset; ensure no `OTEL_*`
   endpoint is inherited on the host.
5. Do not use the optional `mcp-rea` image unless its `meteorjson` / `rea-agents` publishers
   are separately verified.
6. Preserve AGPL-3.0 and record the source SHAs in the fork.

## Scope and limits

Static review only; no dynamic analysis. ARTEX's tree is trusted on a read, not a diff, so
this is a strong negative result, not a proof of absence. Not every one of ARTEX's ~1,646 Go
files was read line-by-line; reviewers read the entrypoints, auth and route code, the data
layer, the clients, the offense and evidence pipeline, and the hardening and sandbox code
directly, and grepped the remainder for the signatures above. Norma's shared base with
upstream was not re-read; only BaaRai's divergence was in question. Publisher identity of
`meteorjson` and `rea-agents`, and the exact CVE records, were checked against public
reporting, not against the vendors' own disclosures in every case. Re-audit on any upstream
pull; an update is a new review, not a free upgrade.
