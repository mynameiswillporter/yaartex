# ARTEX v1

Runs stock, audited ARTEX against one engagement, held to the engagement manifest. A gate container forces every packet ARTEX sends through an egress allowlist and a scope proxy, and every egress decision becomes a `scope.decision` event in an append-only audit stream.

The ARTEX image is a pinned, self-built fork that was audited for backdoors before adoption. The record, the pinned commit, and the residual risks this containment layer is responsible for are in [docs/UPSTREAM-AUDIT.md](docs/UPSTREAM-AUDIT.md).

## Host prerequisites

- Docker Engine with the compose plugin.
- Linux with nftables in the kernel (the gate loads its ruleset inside its own network namespace).
- The pinned ARTEX image, present locally or pullable by digest (`--image-repo`). The manifest's `plumbing.artex_image` must be a full `sha256:<64 hex>`.
- An `ImageProfile` for that digest in `$ARTEX_HOME/profiles/` (start from `compose/profiles/template.yaml.example`). A build with no profile does not provision.
- `openssl`, Python 3.11+, PyYAML.

State lives under `$ARTEX_HOME` (default `~/.artex`), one 0700 directory per engagement.

## Commands

```
./artex provision engagements/acme.yaml --image-repo registry.internal/artex --secret llm_api_key=@/run/secrets/llm.key
./artex run acme-2026-12                       # foreground; Ctrl-C is the kill switch
./artex teardown acme-2026-12 --evidence-dir /srv/evidence
```

`provision` is idempotent and refuses a different manifest for the same engagement id, from the first moment it touches the engagement. `teardown` closes an open run (`torn_down`), copies the evidence after the stack is down, never overwrites evidence already in `--evidence-dir` (a second engagement with the same id lands in `<id>.<fingerprint>`), and fails loudly if any secret could not be removed. `stop` is the kill switch from another shell, `status` shows the stack, and `scope explain` asks the proxy's own decision function about a request without Docker:

```
./artex scope explain engagements/acme.yaml DELETE https://app.acme.test/api/users/9
```

Exit codes: 0 ok or allow, 1 refused or block, 2 error.

## Verify

```
./run.sh                 # manifest, oracle fixtures, scope explain, every unit and component test
smoke/all.sh             # on the Docker host: bring-up, forced egress, CA trust, kill switch
```

`DESIGN.md` explains the shape and says which checks ran where. `oracle/README.md` covers the measurement harness. `plan/index.html` is the full build plan.
