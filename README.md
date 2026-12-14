# mkcert

**English** | [한국어](docs/translations/README.ko.md) | [Español](docs/translations/README.es.md) | [中文](docs/translations/README.zh.md) | [Français](docs/translations/README.fr.md) | [हिन्दी](docs/translations/README.hi.md)

A simple tool for making locally-trusted development certificates with zero configuration.

This is the [0disoft fork](https://github.com/0disoft/mkcert) of [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert) ([commit comparison](https://github.com/0disoft/mkcert/compare/FiloSottile%3Amkcert%3Amaster...master)).

```sh
$ mkcert -install
Created a new local CA 💥
The local CA is now installed in the system trust store! ⚡️
The local CA is now installed in the Firefox trust store (requires browser restart)! 🦊

$ mkcert example.com "*.example.com" example.test localhost 127.0.0.1 ::1

Created a new certificate valid for the following names 📜
 - "example.com"
 - "*.example.com"
 - "example.test"
 - "localhost"
 - "127.0.0.1"
 - "::1"

The certificate is at "./example.com+5.pem" and the key at "./example.com+5-key.pem" ✅
```

<p align="center"><img width="498" alt="Chrome and Firefox screenshot" src="https://user-images.githubusercontent.com/1225294/51066373-96d4aa80-15be-11e9-91e2-f4e44a3a4458.png"></p>

`mkcert -install` creates a local CA and registers it in your system and browser trust stores. `mkcert NAME...` issues leaf certificates signed by that CA without manual OpenSSL commands.

> [!WARNING]
> Never share `rootCA-key.pem`—anyone holding it can intercept TLS traffic trusted by your machine.

## Installation

### macOS (Homebrew)

Installs `mkcert-0disoft` alongside upstream `mkcert` with SHA-256 verification:

```sh
brew tap 0disoft/mkcert https://github.com/0disoft/mkcert.git
brew install 0disoft/mkcert/mkcert-0disoft
mkcert-0disoft -version
```

Your existing `CAROOT` works as-is. Upgrade with `brew update && brew upgrade 0disoft/mkcert/mkcert-0disoft`.

### Windows (Scoop)

```powershell
scoop bucket add 0disoft https://github.com/0disoft/mkcert
scoop install 0disoft/mkcert-0disoft
mkcert-0disoft -version
```

Upgrade with `scoop update && scoop update mkcert-0disoft`.

### Direct download

Download the binary for your platform and `SHA256SUMS` from the [latest 0disoft release](https://github.com/0disoft/mkcert/releases/latest) (first fork release: [v0.14.0](https://github.com/0disoft/mkcert/releases/tag/v0.14.0); `mkcert managed` shipped in [v2.2.1](https://github.com/0disoft/mkcert/releases/tag/v2.2.1)):

| System | Asset suffix |
| --- | --- |
| macOS | `darwin-arm64` (Apple Silicon), `darwin-amd64` (Intel) |
| Linux | `linux-amd64`, `linux-arm64`, `linux-arm` |
| Windows | `windows-amd64.exe` (x64), `windows-arm64.exe` (ARM64) |

Verify checksums with `sha256sum` / `shasum -a 256` (or `Get-FileHash -Algorithm SHA256` on Windows), then `chmod +x` on macOS/Linux.

### Build from source

Requires **Go 1.26.0 or newer** ([go.mod](go.mod)):

```sh
tag=v3.13.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### Browser NSS trust tools & upstream packages

- **NSS (`certutil`)**: `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch), or `mozilla-nss-tools` (openSUSE).
- **Upstream `FiloSottile/mkcert`**: See the [upstream installation guide](https://github.com/FiloSottile/mkcert#installation).

### Command help and shell completion (v3.4)

Use `mkcert -help` for an overview or request help for one managed command. Help works without an initialized CA.

```sh
mkcert managed renew --help
mkcert managed rollback --help
```

Run the matching line in your current shell. The generated scripts complete top-level flags, managed commands and their options for both `mkcert` and `mkcert-0disoft`. If installed under the latter name, replace the executable in the command.

| Shell | Enable for this session |
| --- | --- |
| Bash | `source <(mkcert completion bash)` |
| Zsh | `autoload -Uz compinit && compinit && source <(mkcert completion zsh)` |
| Fish | `mkcert completion fish \| source` |
| PowerShell | `mkcert completion powershell \| Out-String \| Invoke-Expression` |

To review a script first, redirect the output to a file, for example `mkcert completion bash > mkcert.bash`. To issue a certificate for a hostname literally named `completion`, use `mkcert -- completion`.

## What this fork adds

| Capability | Commands |
| --- | --- |
| Inspect local CA trust & registration | [`-status` and `-diagnose`](#inspecting-and-diagnosing-trust) |
| Diagnose trust, PEM pairs, and live endpoints | [`-diagnose -config`](#diagnosing-a-project) |
| Preview and reuse valid PEM pairs | [`-plan`, `-ensure`, and `-days`](#short-lived-certificates-and-reuse) |
| Declarative project manifests (v1–v5) | [`-config`, `-check`, and `-entry`](#project-configurations-v1v5) |
| Live TLS & mTLS endpoint checks | [`-verify-tls` and `-verify-project`](#verifying-live-tls-and-mtls-endpoints) |
| Docker Compose rollouts & Node readiness | [`-deploy-project` and `-check-project-ready`](#docker-compose-rollouts-and-node-readiness) |
| Cross-machine public CA trust & CA rotation | [`-export-ca`, `-trust-ca`, `-rotate-ca`](#exporting-trusting-and-rotating-a-local-ca) |
| Managed PEM deployments & resumable rotation | [`mkcert managed`](#managed-projects-v3) |

## Supported root stores

mkcert manages the macOS/Windows system stores, Linux `update-ca-trust`/`update-ca-certificates`/`trust`, Firefox (macOS/Linux), Chrome/Chromium (on Linux, M146+ defaults to `$XDG_DATA_HOME/pki/nssdb` with `~/.pki/nssdb` taking precedence), and Java `cacerts` (when `JAVA_HOME` is set).

Set `TRUST_STORES` to a comma-separated list of `system`, `nss`, `java`, or `none` to scope which stores are inspected or updated.

## Inspecting and diagnosing trust

- **`-status`**: Read-only check of the active public CA (path, SHA-256 fingerprint, expiration) and per-store `registered` / `trusted` status (`-json` emits `schema_version: 1`).
- **`-diagnose`**: Adds `reason_code` (`ca_missing`, `profile_missing`, `tool_missing`, `permission_denied`, `inspection_timeout`, `trusted_elsewhere`, `trust_policy_incomplete`) and `next_action` hints without touching the private key.
  - On macOS, if `-diagnose` reports `trust_policy_incomplete`, review the store entry and run `mkcert -install -repair-macos-trust`.

```sh
mkcert -status
TRUST_STORES=system,nss mkcert -diagnose -json
```

### Diagnosing a project

```sh
mkcert -diagnose -config mkcert.json
mkcert -diagnose -config mkcert.json -entry web -live -timeout 5s -json
```

Checks the active CA, selected trust stores, and whether each project PEM pair can be reused (`-live` also probes endpoints in v2–v5 configs; exit `0` when diagnosis completes, or use `-check -config` / `-verify-project` to fail scripts on pending issuance or TLS mismatches).

## Short-lived certificates and reuse

Default leaf lifetime is 2 years and 3 months (capped by the CA's expiration). Override with `-days N` (1–823).

- **`-ensure`**: Reuses an existing PEM pair when SANs, key type, usage, and CA match and more than 10% (or >30 days) of lifetime remains; otherwise creates or renews it atomically (`.mkcert-ensure.lock`).
- **`-plan`**: Read-only preview of `-ensure` (`create`, `renew`, `reuse`, `failed`) without initializing the CA or reading its private key.

```sh
mkcert -plan -json -ecdsa -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
mkcert -ensure -json -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

## Project configurations (v1–v5)

Store certificate entries in `mkcert.json` (paths are relative to the config file and must point inside existing project directories):

```json
{
  "schema_version": 1,
  "entries": [
    {
      "id": "web",
      "names": ["localhost", "127.0.0.1"],
      "ecdsa": true,
      "days": 30,
      "cert_file": "web.pem",
      "key_file": "web-key.pem"
    },
    {
      "id": "api-client",
      "names": ["client.localhost"],
      "client": true,
      "cert_file": "api-client.pem",
      "key_file": "api-client-key.pem"
    }
  ]
}
```

```sh
mkcert -plan -config mkcert.json -json
mkcert -check -config mkcert.json -json   # Exits 0 if all reusable, 3 if issuance/renewal needed
mkcert -config mkcert.json -json
mkcert -config mkcert.json -entry api-client -json
```

| Schema | Adds | File |
| --- | --- | --- |
| v1 | Certificate entries (`id`, `names`, `ecdsa`, `client`, `days`) | [v1 schema](schema/mkcert-project-v1.schema.json) |
| v2 | Live `endpoints` (`address`, `server_name`) for `-verify-project` | [v2 schema](schema/mkcert-project-v2.schema.json) |
| v3 | mTLS endpoints (`client_entry`, `health_path`) | [v3 schema](schema/mkcert-project-v3.schema.json) |
| v4 | Docker Compose rollout mapping (`compose_file`, `compose_service`) | [v4 schema](schema/mkcert-project-v4.schema.json) |
| v5 | Node runtime trust probes for `-check-project-ready` | [v5 schema](schema/mkcert-project-v5.schema.json) |

For VS Code completion, map `json.schemas` in `.vscode/settings.json` to the matching schema file.

### Verifying live TLS and mTLS endpoints

- **Single endpoint**:
  ```sh
  mkcert -verify-tls localhost:8443 -timeout 5s -config mkcert.json -entry web -json
  ```
- **Project endpoints (v2+)**:
  ```sh
  mkcert -verify-project -config mkcert.json -timeout 5s -json
  ```
- **mTLS & unauthenticated rejection check (v3+)**: Add `-mtls` to present `client_entry` and verify HTTP `2xx` on `health_path`; add `-require-client-cert` to assert TLS rejects requests without a client cert; add `-wait` to retry refused connections or stale leaves within `-timeout`.
  ```sh
  mkcert -verify-project -config mkcert.json -entry web -mtls -require-client-cert -wait -timeout 20s -json
  ```
- **Isolated environments (Docker / WSL / CI)**: Export an overlap/CA bundle and pin its SHA-256 fingerprint via `-ca-bundle` and `-sha256` (no `CAROOT` or server private keys needed):
  ```sh
  mkcert -verify-project -config mkcert.json -ca-bundle dev-roots.pem -sha256 "$MKCERT_ACTIVE_CA_SHA256" -json
  ```

### Docker Compose rollouts and Node readiness

Map services in a v4 `project.json` (`compose_file` + `compose_service` + `endpoints`) with bind-mounted certificate directories:

```sh
mkcert -deploy-project plan -config project.json
mkcert -deploy-project apply -config project.json -timeout 15s
mkcert -deploy-project recover -config project.json -timeout 15s -json
```

`apply` validates existing certificates, updates and restarts only changed services, verifies live endpoints, and rolls back automatically on failure (recovery state lives under base `CAROOT`).

For v5 Node readiness probes (`examples/compose-node-readiness`), run:

```sh
mkcert -check-project-ready -config project.json -timeout 10s -json > readiness.json
```

## Exporting, trusting, and rotating a local CA

- **Export public CA** (`-overlap` includes both current and next roots during rotation):
  ```sh
  mkcert -export-ca -cert-file rootCA.pem
  mkcert -export-ca -overlap -cert-file dev-roots.pem -json
  ```
- **Cross-machine public CA trust** (keep `rootCA-key.pem` on the issuing host):
  ```sh
  mkcert -plan -trust-ca rootCA.pem -sha256 "$fingerprint" -json
  mkcert -trust-ca rootCA.pem -sha256 "$fingerprint"
  mkcert -untrust-ca "$fingerprint"
  ```
- **Zero-downtime local CA rotation** (keep `CAROOT` on the original directory; choose an empty `--next-caroot`):
  ```sh
  mkcert -rotate-ca prepare -next-caroot "$next_caroot" -json
  mkcert -rotate-ca status -check-trust -json
  mkcert -rotate-ca activate
  mkcert -config mkcert.json # Reissue leaf certs and reload servers
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - Use `mkcert -rotate-ca rollback` before `retire` to revert issuance; use `mkcert -rotate-ca migrate` to upgrade v1 rotation state.
  - Add `-require-project-ready` (and `-mtls` if applicable) on `retire` after `-deploy-project apply` to gate retirement on Compose endpoints and Node trust probes.

## Managed projects (v3)

`mkcert managed` stores each deployment generation in an explicit state directory (`--state`, `--ca`, `--project`) and mounts it read-only into Compose containers at `/run/mkcert` (`tls.crt`, `tls.key`, and `ca.pem`). Existing [v6 manifests](schema/mkcert-project-v6.schema.json) still work. New authorities use v3 by default. Use [v7](schema/mkcert-project-v7.schema.json) for multiple file destinations and up to one Compose project sharing a generation.

```json
{
  "schema_version": 7,
  "project_id": "app",
  "ca_id": "dev",
  "certificates": [{ "id": "api", "names": ["localhost"] }],
  "deployments": [
    { "id": "local", "kind": "file", "directory": "local-tls", "certificates": ["api"] },
    { "id": "gateway", "kind": "compose", "file": "compose.yaml",
      "bindings": [{ "id": "proxy", "service": "nginx", "certificate": "api" }] }
  ],
  "checks": [
    { "id": "live", "kind": "tls", "deployment_id": "gateway", "target": "proxy",
      "certificate": "api", "address": "localhost:8443" }
  ]
}
```

Each file directory receives its selected certificates and a v1 `deployment.json`. Checks reference a deployment by ID. A Compose check's `target` selects a binding. By default, apply, resume and rollback operate on the project. Unregister before removing or moving active file destinations.

In [v3 reports](schema/mkcert-managed-report-v3.schema.json), read `operation` in place of `action` and use `authority.projects[ID]` even for one project. Each entry has its own `revision` and optional `pending_plan`. Independent deployments may run while another project awaits approval. Conflicting file directories and Compose projects are reserved. CA rotation waits for pending deployments. Plan validity depends on the CA epoch and the selected project's revision and active generation.

### Start a file deployment (v3.9)

Run in a new project directory. Skip `init` for an existing authority. Replace `PLAN_ID` with the ID from `plan`. These steps do not install trust.

```sh
mkcert managed scaffold --project my-app --ca dev --name localhost --name 127.0.0.1 --preset file --out mkcert.json
mkcert managed validate --config mkcert.json
mkcert managed context set --state ~/.mkcert-state --ca dev --project my-app
mkcert managed init
mkcert managed register --config mkcert.json
mkcert managed diff
mkcert managed plan
mkcert managed apply --plan PLAN_ID
mkcert managed resolve --directory ./local-tls --certificate api --format json
mkcert managed resolve --directory ./local-tls --certificate api --watch --interval 1s
```

- `scaffold` validates and creates a new manifest. It refuses to overwrite files. The default `file` preset writes a v6 project with certificate `api` (default name `localhost`). `multi` uses v7 with `local-tls` and `worker-tls`. The v6 `compose` preset expects service `web` in `compose.yaml`. The v6 `mtls` preset adds a client certificate and an authenticated `/health` check. Both checks use `127.0.0.1:8443`. Adapt the service, names and port before applying.
- `context show` and `context clear` inspect and remove defaults under the user configuration directory (`mkcert-0disoft/context.json`). Defaults apply across directories to commands supporting `--state`. Explicit flags win. Providing both `--state` and `--ca`, or using `--no-context`, bypasses all defaults. Changing state or CA drops the saved project. `--all`, retirement and status by plan ignore it. `unregister` requires an explicit project. Inherited targets print to stderr.
- `resolve` reads the selected generation from a trusted deployment directory, checks the PEM pair, fingerprint and issuer signature, and prints absolute paths without key contents. An empty `deployment_id` means unload the pair. `--watch` waits for the first manifest and streams changed snapshots as JSON lines. Polling (default 1s, minimum 100ms) can miss short phases. Invalid material ends the stream with an error. See [Node.js](examples/resolve/load.mjs), [Go](examples/resolve/main.go) and [Python](examples/resolve/load.py) for one-shot loading with `mkcert` on PATH.

### Deployment policies and audit reports (v3.8)

[Schema 8](schema/mkcert-project-v8.schema.json) extends v7 on v3 state. To opt in, set `schema_version` to 8 and add either or both fields below. This fragment assumes destinations `local` and `gateway` and four existing `external_tls` checks. Use v3.8 or later for policy projects. Existing v6 and v7 manifests need no edits.

```json
{
  "rollout": {
    "on_failure": "rollback_stage",
    "stages": [
      {"id": "canary", "deployments": ["local"], "observe": "15s"},
      {"id": "services", "deployments": ["gateway"], "require_previous_healthy": true}
    ]
  },
  "approval": {
    "required": ["primary"],
    "groups": [{"id": "remote", "minimum": 2, "checks": ["east", "west", "ci"]}]
  }
}
```

```sh
mkcert managed validate --config project.json
mkcert managed register --state STATE --ca dev --config project.json
mkcert managed plan --state STATE --ca dev --project app
mkcert managed apply --state STATE --ca dev --plan PLAN_ID
mkcert managed history --state STATE --ca dev --project app
mkcert managed inspect --state STATE --ca dev --plan PLAN_ID
```

Replace `PLAN_ID` with the returned plan ID. `rollout` requires at least two destinations. Assign each destination exactly once. Stages and their destinations run in order, and every configured local check must pass. `observe` waits for a positive Go duration and checks the stage again at the end. `require_previous_healthy` rechecks the preceding stage before proceeding. A file destination exposes the candidate under `staged` until the whole plan commits. Compose stages converge every service bound to that destination.

With `rollback_stage`, a failed stage restores its touched destinations in reverse order. Fix the cause and use `managed resume --state STATE --ca dev --plan PLAN_ID` to finish recovery and retry with the same candidate. `rollback_all` rolls back the whole plan. Use a new plan after full rollback. Manual `--deployment` selection cannot override policy order. Starting with v3.13, keep `rollout` for managed mTLS CA rotation and check the order with `rotation-plan`.

An `approval` policy automatically gates deployment, including `renew --apply` and `watch --apply`. Assign each external check to exactly one required entry or group. Each group counts valid signatures from distinct verifier keys. The example needs `primary` plus two different keys in `remote`. Exit 4 means the candidate awaits proof. Use the challenge, attest, submit and resume steps below. The signed project digest covers both policies. Changes to the project or candidate invalidate the old approval. CA retirement still needs live coverage for every certificate. Without an approval policy, `--require-external-tls` still requires all external checks.

`history` lists retained plans, including retired projects. `inspect` selects one plan. In `audit.plans`, compare previous and candidate fingerprints alongside the phase, stage results, proof status and execution timings. A rolled-back candidate may no longer be live. Timing starts with operations run by v3.8. Older records omit unknown values. History pruning removes execution records with their plan.

### Sampled observation, batch approval and recovery previews (v3.12)

For repeated checks, select [schema 9](schema/mkcert-project-v9.schema.json) and use this stage in `rollout.stages`. Keep v8 `observe` for one check at the end. Choose only one of the two fields per stage.

```json
{
  "id": "canary",
  "deployments": ["local"],
  "observation": {
    "duration": "60s",
    "interval": "5s",
    "minimum_successes": 10,
    "maximum_consecutive_failures": 2
  }
}
```

The initial deployment check runs separately. This example samples the stage 12 times, starting at 5 seconds. Each sample checks the deployed files or Compose state and configured local probes. The last sample falls at the duration boundary, even for a partial interval. A missed interval counts as a failure. The third consecutive failure or an unreachable minimum triggers the existing failure policy. The consecutive failure allowance defaults to zero. Use a positive interval no longer than the duration, with at most 10,000 samples. An interrupted window restarts in full on resume. Inspect `plan.stage_runs[].observation` for counts.

```sh
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --outstanding --out-dir challenges
mkcert managed attest --challenge-dir challenges --key verifier.key --out-dir proofs
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof-dir proofs
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation resume --format table
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation rollback --format table
```

- Use dedicated directories per plan. Transfer challenges to the verifier hosts and return the signed JSON files. Run `attest` once per verifier key on its own host. It skips challenges for other keys. Keep private keys on the verifier hosts. The existing single-file commands still work.
- `--outstanding` reuses unexpired challenges and excludes satisfied checks. Each challenge lasts 15 minutes. Use fresh output directories when replacing expired challenges. Differing files are never overwritten. Submission validates the entire directory before saving and accepts exact duplicates without counting them twice. Check `batch.approvals` for remaining requirements. Run `managed resume --state STATE --ca dev --plan PLAN_ID` when ready.
- Recovery previews apply to deployment plans. They inspect saved state and local artifacts without contacting live services or modifying the plan. See `diff.recovery` for artifact status, blockers, approval impact and stage compensation. `--deployment ID` selects a manual rollout target where allowed. A full rollback includes earlier stages. Live checks still run during execution.

### Execution history (v3.10)

```sh
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20 --cursor TOKEN
mkcert managed history --state ./state --ca dev --operation rollback --limit 10
```

- Without a limit, history still returns all matches. Set `--limit` to 1–1000 and pass `audit.next_cursor` as `TOKEN` with the same filters. No cursor means the last page. This is a live view. Plans updated between requests may move.
- Executed plans come first, newest run first, then unexecuted plans by creation time. `--since` accepts a positive duration such as `30d` or `24h` and excludes undated plans. `--operation` matches the plan kind (`deploy`, `retire`) or latest action (`apply`, `resume`, `rollback`). `--status` matches a plan phase or latest run outcome (`success`, `failed`, `awaiting_external`).
- New executions use one atomic JSONL segment per execution ID under `plans/PLAN_ID.json.events/`. Each segment is capped at 1 MiB. Legacy `.json.runs` arrays remain readable. Earlier releases cannot see the new events. The disposable `history-index/` cache is rebuilt on demand. A first query after upgrading may read all retained plans.
- Check `deployment_status` and `audit_status` independently. If a command exits with `audit_write_failed` and deployment status `complete`, the deployment committed. Check `managed status --plan PLAN_ID` before retrying. Restore audit storage separately. External approval still uses exit code 4.

### Progressive deployments (v3.2)

For a v7 project with at least two destinations, start with a normal deploy plan. The example below stages the file consumer, rolls it back, then deploys both destinations from the same candidate.

```sh
mkcert managed apply --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed status --state STATE --ca dev --plan PLAN_ID
mkcert managed rollback --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment gateway
```

Read `plan.rollout` by deployment ID. A successful step with phase `staged` leaves the project reserved. File consumers should already be serving the staged generation. Use `resume` without a selector to process all remaining targets. The last step rechecks the entire project before commit or external approval. Rolling back a target while awaiting approval clears prior evidence. Repeat an interrupted target rollback before advancing.

After commit only whole-project rollback is available. Use whole-project apply or a declared rollout policy for mTLS trust overlap. Changing the Compose destination requires whole-project apply. Keep all writers on v3.2 or newer once you create progressive plan journals.

### Migrate a managed v2 authority

Stop writers, back up the original state and finish pending plans and CA rotation. Run once per CA with a separate, nonexistent destination root. Protect both copies of the private keys.

```sh
mkcert managed upgrade --state OLD --ca dev --check
mkcert managed upgrade --state OLD --ca dev --out NEW
mkcert managed upgrade --state NEW --ca dev --verify
```

Keep OLD at its original path for existing mounts and the migration record. The transfer freezes OLD and preserves CA identity and deployment history. Retry an interrupted transfer with the same `--out`. Recreate unapplied plans. To return before changing the migrated authority or starting a deployment, run `mkcert managed upgrade --state NEW --ca dev --revert`. After committing changes, continue with NEW. Existing v2 state stays in legacy mode until migration. Use `init --compat-v2` only to create legacy state.

### Validate before registering

```sh
mkcert managed validate --config project-v6.json
mkcert managed validate --config project-v6.json --ca dev --compose
```

Run this read-only check before initializing a CA or creating a state directory. It uses the manifest's `ca_id` unless `--ca` specifies the expected ID. Add `--compose` to resolve the Compose configuration and check that the referenced services exist. The JSON report includes `validation.compose_status`. For invalid input, the command exits nonzero and reports `reason_code`, `validation.field` and `validation.resource_id` when a certificate, target or check is identifiable. Live TLS and application readiness are checked during deployment.

### Try the Compose demo

Copy [examples/compose-node-readiness](examples/compose-node-readiness) with ports `8443` and `8080` free (set nginx to `/run/mkcert/tls.crt` and `/run/mkcert/tls.key`; replace `mkcert` with `mkcert-0disoft` if installed via Homebrew/Scoop):

```bash
state="$HOME/.local/share/mkcert-managed-demo"
mk() { mkcert managed "$1" --state "$state" --ca dev "${@:2}"; }

mk init
mkdir -p certs
mk export-ca --out certs/rootCA.pem
docker compose up -d --no-deps frontend
mk register --config project-v6.json
mk plan
# Replace PLAN_ID with the emitted plan_id:
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- Inspect state with `mk status --plan PLAN_ID`, continue interrupted runs with `mk resume --plan PLAN_ID`, or restore the prior generation with `mk rollback --plan PLAN_ID`.
- **Incremental Compose rollouts**: Unchanged certificates are reused via `certificate_artifacts`. Managed apply reads the CA private key only when it needs to sign a certificate and runs the configured checks against live services before committing the deployment. `--parallel N` (default `2`, max `4`) controls concurrency, and `--group GROUP_ID` lets `rollback` restore a single failed dependency group before `resume`.
- **Shared CA**: Register multiple manifests against one `--ca` with distinct `--project ID` values (`authority.projects` tracks each project).

### Deploy to a local app

For an app running directly on the same host, give the project a dedicated `file_target` directory relative to its manifest. The directory must be empty when first claimed. Keep it outside source control and give the app read access to it.

```json
{
  "schema_version": 6,
  "project_id": "local-api",
  "ca_id": "dev",
  "file_target": "local-tls",
  "certificates": [{ "id": "api", "names": ["localhost"] }],
  "checks": [
    { "id": "api-tls", "kind": "tls", "certificate": "api", "address": "localhost:8443" },
    { "id": "app-ready", "kind": "host", "certificate": "api", "port": 8080, "path": "/ready" }
  ]
}
```

Use the normal `register`, `plan`, and `apply` commands. Have the app read `local-tls/deployment.json` as one snapshot and use one generation for both PEM paths. The schema version is `1`. On `staged` or `reverting`, load `staged` so live checks can see the candidate. On `active`, use `active`. A null selected generation means there is no managed pair to load. Reload when the selected `deployment_id` changes. Resolve `certificates.api.cert_file`, `certificates.api.key_file`, and `ca_file` relative to `local-tls`. The CA file contains the issuer's public certificate.

The optional `host` check requests `http://127.0.0.1:8080/ready`. Have the app make its own HTTPS request and return HTTP 200 with `{"status":"ready","peer_leaf_sha256":"<observed SHA-256 fingerprint>"}`. mkcert compares the fingerprint to the issued certificate. Each host check also requires a TLS check for the same certificate.

`resume` keeps the staged deployment ID. `rollback` switches the manifest back to the previous verified generation, or to `inactive` after rolling back the first deployment. Unregistering deactivates the manifest once the file consumers have been retired. Exported generations stay in the target directory for file consumers and rollback.

### Check for and apply certificate renewals

```sh
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --check
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --apply
```

`--check` reports each certificate's action, reason, current expiry, and renewal window in `renewal.certificates`. It needs only the CA's public certificate. Exit status `0` means every certificate can be reused, `3` means one or more need issuance, and `1` means the check was blocked or failed. Omit `--project` when the CA has one registered project.

Run `--apply` directly from a scheduler or CI job for one renewal pass. A project with reusable certificates needs zero new plans, artifacts, or Compose calls. When issuance is needed, the command returns the normal deployment plan ID and applies it, including file publication and live checks when configured. Use `managed resume --plan ID` or `managed rollback --plan ID` for a pending plan. While a CA rotation is in progress, the report includes `renewal.rotation_ca_sha256`. Use the regular deployment workflow for configuration-only changes and CA rotation.

For a shared CA, add `--all` to report or renew every registered project:

```sh
mkcert managed renew --state STATE --ca dev --all --check --parallel 2
mkcert managed renew --state STATE --ca dev --all --apply
```

`renewal.projects` lists results in project ID order, with each project's certificate decisions and plan ID when applicable. The read-only check reports all projects using up to `--parallel` concurrent assessments. Any error takes precedence over exit code `3`. Apply processes one project at a time and stops at the first failure or pending approval. Completed projects stay committed, and later projects are marked `not_run`. Resolve a pending plan with `resume` or `rollback`, then run the batch again to reassess the current state.

Add `--require-external-tls` to renewal apply to require approval on each deployment created by that run. A project that needs renewal must have an `external_tls` check for this mode. Exit code `4` identifies the waiting plan.

### Watch renewal windows and deployments (v3.7)

```sh
mkcert managed watch --state STATE --ca dev --all --live --once
mkcert managed watch --state STATE --ca dev --project app --events jsonl
mkcert managed watch --state STATE --ca dev --all --parallel 2 --apply
```

`watch` runs in the foreground on v3 state. Start with the first command to inspect once. Only `--apply` enables issuance and deployment, including first issuance. `--all` includes newly registered projects. To limit scope, select `--project ID` or omit both selectors for a single-project authority. Stop with Ctrl+C. Restart the command after a reboot to reassess immediately.

- Projects run independently with up to `--parallel` workers (default 2, range 1–4). Watch wakes at the earliest renewal window or the next poll (`--interval 5m`, minimum 1s). Failures retry with exponential backoff from 1s up to the shorter of 5 minutes and the interval. CA rotation blocks renewal.
- `--live` also checks committed file generations, Compose configuration and container readiness, and configured local TLS/mTLS checks against saved leaf fingerprints. Drift alone never triggers redeployment. Resolve interrupted plans separately. Pending deployments skip active-generation checks.
- Add `--require-external-tls` to `--apply` to require external proof for new deployments. Watch never approves or resumes pending plans. `approval.overdue` flags unresolved checks after `--approval-timeout` (default 24h since the last plan file update). Inspect with `managed doctor` and use the normal challenge, submit and resume workflow.
- Standard output follows the [JSON Lines event schema](schema/mkcert-managed-watch-v1.schema.json). Unchanged observations are suppressed within each process. Use `--once` for CI. Exit precedence is failure or drift (1), pending approval including ready to resume (4), issuance needed or expiring (3), then success (0).

### Persistent watch and user services (v3.11)

```sh
mkcert managed watch --state STATE --ca dev --all --persist --once
mkcert managed events --state STATE --ca dev --project app --since 24h
mkcert managed events --state STATE --ca dev --cursor 42 --follow
```

- `--persist` commits the project checkpoints and JSONL event history to `watch.json` under the authority before printing. Each event has an `event_id` and an increasing `sequence` within that authority. Restarting rechecks current certificates and state immediately. Matching checkpoints restore duplicate suppression and the failure count used for retries. An unchanged `--once` check may print nothing while retaining its exit code.
- Each consumer saves its last processed sequence and passes it as an exclusive `--cursor` (replace 42 above). `--follow` polls every second. Retention is seven days, at most 4,096 events and 8 MiB including checkpoints. Older records are trimmed on writes. An expired cursor returns an error. Omit it to replay available history. Project filters exclude authority-wide events.
- The scheduler spreads periodic checks by up to 5% (maximum 30s) before their deadlines. It refreshes the registry at least every five minutes or at the configured interval if shorter. Publication still checks current revisions and resource claims. Only one continuous or persistent watcher runs per authority.

```sh
mkcert managed service install --state STATE --ca dev --all --dry-run
mkcert managed service install --state STATE --ca dev --all
mkcert managed service status --state STATE --ca dev
mkcert managed service uninstall --state STATE --ca dev
```

Install from a stable binary location. The user service starts immediately and on login via Windows Task Scheduler, a macOS LaunchAgent or Linux systemd with a user manager. It pins absolute paths, ignores saved context at runtime and always persists events. Use `--project ID` instead of `--all` to watch one project. Preview with `--dry-run` before installing. **Only adding `--apply` to install enables automatic issuance and deployment.** Stop foreground watchers first. To change settings or move the binary, uninstall and reinstall. Removal leaves the CA, certificates and event history intact.

### Renew independent projects in parallel (v3.1)

Use `--all --independent` on v3 state to continue past individual failures and approval waits. Each project commits separately. `--parallel` limits concurrent projects (default 2, range 1–4). CA rotation still blocks renewal.

```sh
mkcert managed renew --state STATE --ca dev --all --independent --apply --parallel 2 --require-external-tls
mkcert managed renew --state STATE --ca dev --all --independent --check
mkcert managed renew --state STATE --ca dev --all --independent --resume-ready
```

Read each `renewal.projects[]` row for its `project_id`, `plan_id` and `approval.outstanding_checks`. For each outstanding check, run the challenge, attest and submit steps below. Repeating apply keeps pending plans. Check reports `approval.ready` without promoting staged certificates.

`--resume-ready` considers **all** deployments already awaiting external verification under the CA, including individually started plans. It starts no new plans, revalidates proofs and local checks, and uses each saved plan's options. Use `resume --plan ID` to limit the scope to one plan. Resolve interrupted deployments separately via resume or rollback.

Use `summary` for counts. `ready_to_resume` is a subset of `awaiting_external`. Exit precedence is failure (1), approval pending (4), issuance needed on check (3), then success (0). Partial success never undoes other projects.

### Unregister a project and prune deployments

Remove the project's Compose containers or retire its file consumers before unregistering it. For a deployed file-only project or an older Compose deployment without Docker engine records, use `--confirm-inactive` after retiring its consumers. Running and stopped Compose containers, bind mounts on the inspected engine, pending plans, and CA rotation can block unregistering.

```sh
mkcert managed unregister --state STATE --ca dev --project PROJECT_ID
mkcert managed prune --state STATE --ca dev
mkcert managed prune --state STATE --ca dev --apply
```

`prune` previews each artifact's disposition. `--apply` removes eligible Compose artifacts after refreshing the mount inventory. Active deployments, reused PEM directories, resumable plans and rollback artifacts stay available. File-only deployments and artifacts without a matching recorded Docker engine stay in place. Keep managed Compose files within the recorded engine's lifecycle and finish any manual container changes before cleanup. Historical plans remain available through `status --plan`.

### Preview and diagnose managed projects (v3.6)

```sh
mkcert managed diff --state STATE --ca dev --project app --format table
mkcert managed doctor --state STATE --ca dev --all --format summary
mkcert managed status --state STATE --ca dev --project app --deployment local --format json
```

On v3 state, `diff`, `doctor` and `status` accept `--format json|table|summary`. JSON remains the default. Use the [v3 report schema](schema/mkcert-managed-report-v3.schema.json) for automation. These inspections do not issue certificates, save plans or start services. They take authority locks, so a long inspection can delay writes.

- `diff` previews a full apply of the registered configuration. Select one project, or omit the ID for a single-project CA. Add `--require-external-tls` to preview a gated plan. `--deployment ID` filters destination rows and counts. Certificate decisions and approval scope remain project-wide. A full apply publishes a new file generation even when all certificates are reusable. Compose `converge` lists services selected for Compose up. Docker decides which containers to replace. `detach` leaves old services running. When Compose information is unavailable, check `diff.unknown` before proceeding, even on exit 0.
- `doctor` checks the public CA, recorded trust locations, registration, certificate decisions, saved artifacts, published file generations, Compose configuration and container readiness, and pending plans including external proofs. Use `--all` or `--project ID`. Pending deployments report recovery or approval status separately from normal renewal decisions. Each issue has a `next_command` argument array for review. Exit 0 means no issues detected. Exit 1 with `action_required` means review the findings. This does not test live TLS endpoints or signing-key availability.
- `status` accepts `--project ID` and/or `--deployment ID` to filter active destinations. Query a saved plan separately with `--plan ID`. For v6 manifests the default destination ID is `default`.

### Managed state and history (v3.5)

Independent renewal reads each project's snapshot under its project lock. Publication rechecks the latest index, writes only changed snapshots and atomically replaces the index. Existing v3 state works without migration. Full reports still include every project.

```sh
mkcert managed prune --state STATE --ca dev --history
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d --apply
```

Any history option selects v3 snapshots and saved plans only. Preview first. Check `prune.history` for IDs, sizes and reasons, and `prune.reclaimable_bytes` for the estimated total file size when eligible entries exist. With `--apply`, removed plans can no longer be queried with `status --plan`. Deployment artifacts are managed separately by plain `prune`.

`--history` alone selects all unprotected records. `--keep-generations N` keeps the newest N files per project separately for plans and snapshots, including protected records. Multi-project plans form a separate group. `--older-than` uses file modification time and accepts whole days (24 hours each) or Go durations such as `12h`. When combined, both filters must allow deletion. Active snapshots, pending and current plans, rollback chains and plans needed to check Compose mounts remain protected. Cleanup takes the exclusive authority lock.

### Migrating a legacy project

Stop legacy writers, back up your old state, and import into a managed state directory:

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### Require external TLS proof before deployment completes

Register one or more `external_tls` checks with their enrolled Ed25519 `verifier_key` values. Use `--require-external-tls` when planning the deployment. The initial apply switches services to the candidate, runs configured local checks, and exits with status `4` and phase `awaiting_external`.

```sh
mkcert managed plan --state STATE --ca dev --project app --require-external-tls
mkcert managed apply --state STATE --ca dev --plan PLAN_ID
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --project app --check ci-tls --out challenge.json

# On the external verifier
mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json

# Back on the authority host
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof proof.json
mkcert managed resume --state STATE --ca dev --plan PLAN_ID
```

Submit a fresh proof for every external check. Each challenge is valid for 15 minutes and binds the deployment plan, staged generation and leaf fingerprint. Resume checks the proofs and rechecks local deployment health before marking the generation active. During the wait, `managed rollback --plan PLAN_ID` can restore the previous generation. For v3 plans use v3 on both hosts. Signed challenges also bind the CA epoch, project revision and deployment ID.

### Resumable CA rotation (v3.13)

```sh
mkcert managed rotation-plan --state STATE --ca dev --format table
mkcert managed rotate --state STATE --ca dev --apply
mkcert managed rotate --state STATE --ca dev --resume
mkcert managed rotate --state STATE --ca dev --resume --confirm-retire ROTATION_ID
```

1. Use `rotation-plan` on v3 state to inspect coverage, dependencies, pending plans and recorded trust locations. Blockers return exit 1. Future endpoint health and external approvals are listed separately under `rotation_plan.unconfirmed`.
2. Start once with `--apply`. The authority records the rotation ID and project plan IDs in `rotation-run.json`. The command prepares the next CA, checks trust, activates it and migrates projects in order. If it stops at `trust`, verify the new public root in the recorded locations. Use `managed trust --generation next` with the intended stores or distribute the public overlap bundle as described below. The workflow does not install OS trust automatically.
3. After an interruption, fix the reported issue and use `--resume`. Exit 4 requires external proofs for the returned `plan_id`. Use the challenge, attest and submit commands above, then resume. Keep the registration set unchanged. Review `rotation.recovery` and use `managed diff --plan PLAN_ID --operation rollback` for deployment recovery. A full policy rollback needs a new plan, created on the next rotation resume.
4. **Stop at `awaiting_confirmation` and verify all consumers have migrated.** Replace `ROTATION_ID` with `rotation.rotation_id` to authorize retirement. Confirmation persists across retries. The command redeploys managed mTLS bundles with the new root alone, then runs the existing retirement checks and removes owned old trust. A retirement plan may require fresh external proofs. Check for `rotation.phase` equal to `complete`.

With a declared rollout, Compose first loads both roots with the previous leaves. The TLS and client probes must pass before the new leaves advance in policy order. Put any file destination exporting the same mTLS certificate after the Compose destination. Unrelated files keep their stage order. Trust overlap preserves certificate compatibility during the switch. Container restarts may still interrupt connections. Keep all writers on v3.13 or newer during this workflow. The individual CA commands below remain available for manual rotations.

### Managed CA rotation & external TLS attestation

```bash
mk prepare-ca
mk trust --generation next --stores system
mk export-ca --overlap --out dev-roots.pem
# Reload consumers with the overlap bundle, then:
mk activate-ca
mk plan
mk apply --plan DEPLOY_PLAN_ID
mk plan --operation retire --parallel 2
mk apply --plan RETIRE_PLAN_ID
```

After `activate-ca`, v3.2 can replace the per-project deployment steps above with a rotation batch. Run these before planning retirement.

```bash
mk renew --all --independent --rotation --check
mk renew --all --independent --rotation --apply --parallel 2
```

Check exits with code 3 when issuance is needed. Repeating apply verifies already migrated artifacts without deploying them again. Add `--require-external-tls` to apply to gate each new deployment. After submitting proofs, use `mk renew --all --independent --rotation --resume-ready`. Retirement remains a separate plan with its own proofs.

With a shared CA, retirement checks up to `--parallel` projects at a time (1–4, default 2) and reports the results in project ID order under `project_checks`. It rechecks configuration and evidence after the live checks and removes trust entries sequentially.

To require signed TLS verification from an external CI runner or remote host before retirement:

1. Generate an Ed25519 key on the verifier (`mkcert managed verifier-keygen --out verifier.key`) and add its public `verifier_key` under an `external_tls` check in `project.json`.
2. Export a 15-minute challenge: `mk challenge --plan RETIRE_PLAN_ID --project PROJECT_ID --check ci-tls --out challenge.json`.
3. Attest on the verifier: `mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json`.
4. Submit and retire: `mk submit --plan RETIRE_PLAN_ID --proof proof.json && mk apply --plan RETIRE_PLAN_ID`.

### mTLS in managed Compose

Set `client: true` on the client certificate, mount `/run/mkcert/ca.pem` on both services, and configure a `tls` check with `target`, `client_certificate`, `client_target`, `health_path`, and `client_probe` (`{ "port": 3000, "path": "/certificates/ready" }`). During CA rotation, mkcert automatically steps through overlapping trust before switching leaf pairs.

## Additional options & usage tips

Place flags before hostnames (e.g., `mkcert -key-file key.pem -cert-file cert.pem example.com '*.example.com'`):

- `-cert-file FILE`, `-key-file FILE`, `-p12-file FILE`: Custom output paths.
- `-ecdsa`: Use a P-256 key; `-client`: Client authentication certificate; `-pkcs12`: Emit `.p12` (password `changeit`).
- `-csr CSR`: Sign an existing CSR (max 1 MiB; supports DNS/IP/email/URI SANs without passwords).
- **S/MIME**: Passing an email address (`mkcert name@example.com`) generates an S/MIME certificate.
- **Node.js**: Use `--use-system-ca` on supported Node versions or `export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"`.
- **Mobile devices**: Export `rootCA.pem` via `mkcert -export-ca -cert-file rootCA.pem`. Install and enable full trust in iOS/iPadOS Settings ([profile guide](https://support.apple.com/en-us/102400), [trust guide](https://support.apple.com/en-ca/102390)), or configure a debug trust anchor in Android ([Network Security Config](https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa)).
- **`CAROOT`**: Print the active CA folder with `mkcert -CAROOT`; override via the `CAROOT` environment variable.

## Development & releases

Build from the repository root with `go build .`. [main.go](main.go) passes the release version and process streams to [internal/app](internal/app), which handles CLI commands, state persistence and deployment workflows.

| Package | Responsibility |
| --- | --- |
| [certificate](internal/certificate) | Leaf certificate policy, fingerprints and reuse decisions |
| [fileio](internal/fileio) | Output path checks, locks, staged writes and platform permissions |
| [managed](internal/managed) | Project and authority models, Compose dependency groups and parallel jobs |
| [truststore](internal/truststore) | System, NSS and Java trust operations |
| [verification](internal/verification) | TLS and mTLS probes, certificate pinning and HTTP health checks |

Unit tests live beside the code. Run the commands below from the root to include all packages and [release checks](tests).

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# On Linux / macOS:
go test -race -mod=readonly ./...
```

- Release artifacts are built with `bash scripts/build-release.sh <tag> /tmp/mkcert-release` using Go 1.27.5 ([release.yml](.github/workflows/release.yml)).
- The Linux release smoke test uses the built binary with the Compose demo. It verifies the initial rollout, interrupts a second rollout by stopping the frontend, and checks that `resume` activates the same staged certificate after the frontend returns.
- Pushing a version tag runs **Prepare release** across Linux, macOS, and Windows and creates a GitHub draft release; publishing it triggers [packages.yml](.github/workflows/packages.yml) to verify checksums and update the Homebrew formula and Scoop manifest.
