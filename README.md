# mkcert

mkcert is a simple tool for making locally-trusted development certificates. It requires no configuration.

This is the [0disoft fork](https://github.com/0disoft/mkcert) of
[FiloSottile/mkcert](https://github.com/FiloSottile/mkcert).

## What this fork adds

| Task | Fork commands |
| --- | --- |
| Inspect a local CA's registration and trust status | [`-status` and `-diagnose`](#diagnosing-trust), with JSON output for scripts |
| Diagnose trust, generated PEM pairs, and running services together | [`-diagnose -config`](#diagnosing-a-project) |
| Preview changes and reuse valid certificates | [`-plan`](#previewing-certificate-changes), [`-ensure` and `-days`](#short-lived-certificates-and-reuse) |
| Share a certificate configuration across a project | [`-config`, `-check`, and `-entry`](#managing-a-projects-certificates) |
| Trust a public CA on another machine and track its registration | [`-trust-ca` and `-untrust-ca`](#trusting-a-public-ca-on-another-computer) |
| Replace a local CA with a period of overlapping trust | [`-rotate-ca`](#rotating-a-local-ca) and [`-export-ca -overlap`](#exporting-public-ca-bundles) |
| Check the certificates running HTTPS services actually present | [`-verify-tls`](#verifying-a-running-https-service) and [`-verify-project`](#verifying-project-endpoints) |
| Check project TLS in Docker, WSL, or CI using public certificates | [`-verify-project -ca-bundle -sha256`](#verifying-in-a-separate-environment) |
| Replace certificates in running Docker Compose services and recover on failure | [`-deploy-project`](#replacing-certificates-in-docker-compose) |
| Require host TLS and a running Node app's HTTPS trust checks in CI | [`-check-project-ready`](#checking-node-runtime-trust-in-ci) |
| Check mTLS readiness and confirm clients without a certificate are rejected | [`-mtls -require-client-cert`](#checking-mtls-and-service-readiness) |
| Check Compose rollout and app trust before removing the previous CA | [`-rotate-ca retire -require-project-ready`](#guarding-compose-ca-retirement) |
| Manage projects with versioned PEM deployments and resumable CA retirement | [`mkcert managed`](#managed-projects-v2) |

## Managed projects (v2)

The managed CLI uses an explicit state directory, CA ID and project ID. It
stores each issued certificate and key together in a deployment generation.
Compose mounts that generation as a read-only directory at `/run/mkcert`.
Configure each managed service to read `/run/mkcert/tls.crt` and
`/run/mkcert/tls.key`. Give the service process access to the mounted files
and keep the host state directory private.

Use the [version 6 schema](schema/mkcert-project-v6.schema.json) for managed
projects. `certificates` contains issuance settings, `targets` maps existing
Compose services to certificates, and `checks` declares TLS, Node readiness and
external TLS checks. A Compose target needs a TLS check that names it as
`target`, or a client probe that names it as `client_target` in an mTLS check.
A Compose TLS check uses a loopback host address and accepts a separate
server name.

### Try the managed Compose demo

Copy the [example directory](examples/compose-node-readiness) and open the
copy in Bash with ports 8443 and 8080 free. In its `nginx.conf`, set
`ssl_certificate` to `/run/mkcert/tls.crt` and `ssl_certificate_key` to
`/run/mkcert/tls.key`. Choose a fresh, private state directory for the demo.
If you installed the Homebrew or Scoop package, use `mkcert-0disoft` in the
`mk()` function below.

```bash
state="$HOME/.local/share/mkcert-managed-demo"
mk() { mkcert managed "$1" --state "$state" --ca dev "${@:2}"; }
mk init
mkdir -p certs
mk export-ca --out certs/rootCA.pem
docker compose up -d --no-deps frontend
mk register --config project-v6.json
mk plan
```

Copy the emitted `plan_id` and use it in place of `PLAN_ID` below. Apply starts
the API with its managed certificate. The frontend readiness check then
uses the public CA exported above. To install the CA in the host system
store for browser access, run `mk trust --stores system`.

```bash
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

After a failed application, use `mk resume --plan PLAN_ID` to continue the
saved operation or `mk rollback --plan PLAN_ID` to restore the preceding
deployment. A plan records the CA revision, manifest digest and Compose
configuration. If any of these change before applying the plan, inspect the
change and plan again.
Use `mk status --plan PLAN_ID` for the last persisted phase and verification.
The managed CLI returns a JSON envelope with `schema_version: 2`.
For a project without Compose targets, the active artifact ID is in
`authority.deployment.artifact` for one project or
`authority.projects[PROJECT_ID].deployment.artifact` for a shared CA.
Its PEM pairs are under `STATE/authorities/CA/deployments/ARTIFACT/certificates/ID/`.
When a live check blocks the first apply because the consumer still serves
the previous leaf, use `plan.staged_deployment.artifact` to locate the new
pair. Point the consumer at that pair and resume the plan.

### Deploying changed Compose services

A deployment reuses the mounted directory for each unchanged, valid
certificate with the same application trust bundle. Projects with a verified
v2.2 deployment and unchanged Compose settings and target bindings only
converge the affected groups. Services that share credentials or have declared
Compose, mTLS, or Node check dependencies stay together. A no-change apply
to a running, healthy deployment runs the registered readiness checks
without running `docker compose up`. A stopped, missing, or unhealthy managed
container triggers convergence for its group.
First deployments, including existing v2.1 deployments being applied for
the first time under v2.2, establish a baseline using a full rollout.

Set `mk plan --parallel 1` for sequential execution. The default is two,
with a maximum of four. `mk status --plan PLAN_ID` shows each affected
group and its phase. After a group fails, use
`mk rollback --plan PLAN_ID --group GROUP_ID` to restore and verify only
that group against the previous deployment. The plan stays pending while
the project contains mixed generations. `mk resume --plan PLAN_ID` retries
unfinished or restored groups and rechecks the project before committing.
The existing rollback command restores the whole deployment.

The JSON deployment's `certificate_artifacts` map lists reused certificate
directories by certificate ID. Use its entry in place of `artifact` when
locating a reused PEM pair. To return to a v2.1 binary, use a matching v2.1
state backup and restore the corresponding Compose deployment.

### Migrating an existing project

Finish any pending legacy deployment recovery or CA rotation and stop the
legacy writers before importing. Retain a backup of the old state. The
import verifies the active CA and its key and preserves the root fingerprint.
The project conversion leaves the original manifest and PEM files in place.

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web \
  --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

Review the generated mappings and configure Compose consumers to read the
managed mount paths before the first apply. Registration with `--legacy`
imports the existing PEM pairs and records them as the initial generation.
Use matching pairs for each migrated entry. With a v1 manifest, add explicit
TLS checks before rotating the CA. The standalone legacy commands still
operate on unmanaged CA directories. After switching writers, use managed
rollback for live state. An old backup predates any later trust changes.

### Rotating and retiring a managed CA

```bash
mk prepare-ca
mk trust --generation next --stores system
mk export-ca --overlap --out dev-roots.pem
```

Register the next CA in the same stores used for the current CA. Reload the
public overlap bundle in consumers before deploying certificates from the
next CA. In the Compose demo, copy `dev-roots.pem` to a temporary file in
`certs/`, rename it to `rootCA.pem`, and run
`docker compose up -d --no-deps --force-recreate frontend`.

```bash
mk activate-ca
mk plan
mk apply --plan DEPLOY_PLAN_ID
mk plan --operation retire
```

Retirement checks the currently deployed leaf fingerprints and every
declared runtime check. For projects with external checks, submit the
[signed evidence](#requiring-tls-evidence-from-another-environment) before applying
the retirement plan. The registered configuration cannot change during the
rotation. Removal covers registrations whose ownership has been recorded.

```bash
mk apply --plan RETIRE_PLAN_ID
```

Use the saved retirement plan to resume a partial removal or restore recorded
trust changes.

### Requiring TLS evidence from another environment

Generate an Ed25519 verifier key on a trusted CI runner or remote machine.
Keep the private file on that verifier and enroll the returned public
`verifier_key` in the project's `checks` before beginning the rotation.

```bash
mkcert managed verifier-keygen --out verifier.key
```

```json
{
  "id": "ci-tls",
  "kind": "external_tls",
  "certificate": "web",
  "address": "dev.example.test:8443",
  "server_name": "dev.example.test",
  "verifier_key": "REPLACE_WITH_THE_GENERATED_PUBLIC_KEY"
}
```

After applying the deployment from the new CA and planning retirement, issue
a challenge in the managed environment. Use the registered `project_id` for
`--project`. Transfer `challenge.json` to the verifier through a trusted
channel.

```bash
mk challenge --plan RETIRE_PLAN_ID --project PROJECT_ID --check ci-tls --out challenge.json
```

On the verifier, run the live TLS check. It verifies the server name, CA
chain and exact deployed leaf before signing with its own verifier key.

```bash
mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json
```

Return `proof.json` to the managed environment, submit it and apply the plan.

```bash
mk submit --plan RETIRE_PLAN_ID --proof proof.json
mk apply --plan RETIRE_PLAN_ID
```

Retirement requires a submitted proof for every enrolled external check. Each
challenge expires after 15 minutes and accepts one signed observation.
A new challenge replaces the previous challenge and proof for that check.
If retirement is already pending and a proof expires, request a new challenge,
submit its proof and use `mk resume`. An `external_tls` check verifies server
TLS. Keep the local runtime probes for Compose health and mTLS.

### Sharing a CA across projects

Use a distinct project ID for each manifest and register them against the
same managed CA. Use `mk plan --project ID` for each deployment and give
separate Compose projects distinct Compose names. A single registration
can omit `--project`. The JSON report lists each registered project's
deployment under `authority.projects` when the CA is shared.

During a CA rotation, deploy each project with the next CA before planning
retirement. The saved retirement plan covers every registered project.
Adding a registration before applying the plan requires planning again.
A failed project check keeps retirement pending and reports the affected
project. You can roll back an individual project's latest deployment while
it is still active and the CA generation is unchanged. After retirement,
the saved retirement plan covers compensation for the CA trust changes.

### Rolling out mTLS with Compose

Declare separate server and client certificates and map each to its own
Compose service. Set `client: true` on the client certificate. Both services
read their generation from `/run/mkcert/tls.crt` and
`/run/mkcert/tls.key`. Configure the server to require and validate client
certificates using `/run/mkcert/ca.pem` and the client to validate the server
using its own mounted `ca.pem`.

This TLS check links the server target `api` and client target `frontend`.
The `client_probe` runs inside the client service and requests its loopback
readiness route.

```json
{
  "id": "mutual-tls",
  "kind": "tls",
  "target": "api",
  "certificate": "api",
  "address": "127.0.0.1:8443",
  "server_name": "localhost",
  "client_certificate": "frontend",
  "client_target": "frontend",
  "health_path": "/ready",
  "client_probe": {"port": 3000, "path": "/certificates/ready"}
}
```

The client readiness route makes its own request with its mounted
credentials and configured trust. Its JSON response supplies
`status: "ready"`, `peer_leaf_sha256` from the TLS connection, and
`client_leaf_sha256` as observed by the server and returned to the client.
mkcert also verifies the server directly and requires TLS to reject a
connection without client credentials. The client container needs Node.js
for mkcert's loopback probe helper.

Deploy the mTLS configuration before the first CA rotation. When rotating,
mkcert first deploys overlapping trust on both services with their prior
certificates and verifies that connection. It then switches both PEM pairs
to the new CA and verifies the new fingerprints. Rollback restores the
prior pairs with overlapping trust. After CA retirement, apply a deployment
for each mTLS project to narrow its application trust bundle to the current
root.

The standalone commands and schemas v1–v5 are documented below.

For the full commit history, see the [comparison with upstream](https://github.com/0disoft/mkcert/compare/FiloSottile%3Amkcert%3Amaster...master).

```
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

Using certificates from real certificate authorities (CAs) for development can be dangerous or impossible (for hosts like `example.test`, `localhost` or `127.0.0.1`), but self-signed certificates cause trust errors. Managing your own CA is the best solution, but usually involves arcane commands, specialized knowledge and manual steps.

`mkcert -install` creates a local CA if needed and registers it with the
selected trust stores. `mkcert NAME...` issues a certificate for the named
hosts. Configure your server to use the generated certificate and key.

## Installation

> **Warning**: the `rootCA-key.pem` file that mkcert automatically generates gives complete power to intercept secure requests from your machine. Do not share it.

### Install on macOS with Homebrew

The fork's `mkcert-0disoft` formula installs a SHA-256-pinned release binary
for Apple Silicon or Intel. It can be installed alongside Homebrew's upstream
`mkcert` package.

```sh
brew tap 0disoft/mkcert https://github.com/0disoft/mkcert.git
brew install 0disoft/mkcert/mkcert-0disoft
mkcert-0disoft -version
```

Use `mkcert-0disoft` in place of `mkcert` for this package. `brew update` and
`brew upgrade 0disoft/mkcert/mkcert-0disoft` pick up published formula updates.
Your existing `CAROOT` also works with the Homebrew binary.

### Install on Windows with Scoop

The 0disoft bucket provides `mkcert-0disoft` for x64 and ARM64. Scoop checks
the SHA-256 of the matching binary during installation.

```powershell
scoop bucket add 0disoft https://github.com/0disoft/mkcert
scoop install 0disoft/mkcert-0disoft
mkcert-0disoft -version
```

Use `mkcert-0disoft` in place of `mkcert` in the examples below when using
the Scoop package. To upgrade, refresh the bucket and update the package.

```powershell
scoop update
scoop update mkcert-0disoft
```

### Download the 0disoft fork

Download your binary and `SHA256SUMS` from the [latest 0disoft release](https://github.com/0disoft/mkcert/releases/latest).

| System | Release asset suffix |
| --- | --- |
| macOS | `darwin-arm64` (Apple Silicon), `darwin-amd64` (Intel) |
| Linux | `linux-amd64` (x86-64), `linux-arm64` (64-bit ARM), `linux-arm` (32-bit ARM) |
| Windows | `windows-amd64.exe` (x64), `windows-arm64.exe` (ARM64) |

On Linux or macOS, use `sha256sum` or `shasum -a 256` on the downloaded
file. On Windows, use PowerShell's `Get-FileHash -Algorithm SHA256`.
Compare the result with the matching filename in `SHA256SUMS`. On Linux
and macOS, add execute permission with `chmod +x` after verifying the file.
Run the binary by its explicit path with `-version` before placing it on
your `PATH`. For example, `./mkcert-v2.2.1-linux-amd64 -version` reports
`v2.2.1`.

### Build a tagged release from source

Source builds require **Go 1.26.0 or newer** as specified in [go.mod](go.mod).
Use the same fork tag for the checkout and the binary version.

```sh
tag=v2.2.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### Install optional browser trust tools

For NSS browser trust stores, install `nss` on macOS with `brew install nss`
or `sudo port install nss`. On Linux, the package providing `certutil` is
`libnss3-tools` on Debian and Ubuntu, `nss-tools` on Fedora and RHEL,
`nss` on Arch, or `mozilla-nss-tools` on openSUSE.

### Upstream packages

Homebrew, MacPorts, Arch, Chocolatey, the Scoop `extras` bucket, and
`dl.filippo.io` distribute FiloSottile's upstream mkcert.
For those channels, see the [upstream installation guide](https://github.com/FiloSottile/mkcert#installation).

## Fork release history

[v0.14.0](https://github.com/0disoft/mkcert/releases/tag/v0.14.0) is the first
packaged release of this fork. Its binaries include the work recorded under
the earlier development milestones `v1.9.0`–`v1.11.0` and `v0.12.0`–`v0.13.0`.
`mkcert managed` first shipped in [v2.2.1](https://github.com/0disoft/mkcert/releases/tag/v2.2.1).
Use the [fork's GitHub Releases](https://github.com/0disoft/mkcert/releases)
to identify published fork versions. The repository also inherits upstream
tags, including upstream's `v1.4.4`.

## Supported root stores

mkcert supports the following root stores:

* macOS system store
* Windows system store
* Linux variants that provide either
    * `update-ca-trust` (Fedora, RHEL, CentOS) or
    * `update-ca-certificates` (Ubuntu, Debian, OpenSUSE, SLES) or
    * `trust` (Arch)
* Firefox (macOS and Linux only)
* Chrome and Chromium
* Java (when `JAVA_HOME` is set)

Set `TRUST_STORES` to a comma-separated list of `system`, `java`, and `nss`
to select the stores to check or update. Spaces around names are allowed and
unknown names are rejected. Use `none` to skip trust store work.

On Linux, Chromium M146 and later default to `$XDG_DATA_HOME/pki/nssdb`,
usually `~/.local/share/pki/nssdb`. An existing `~/.pki/nssdb` directory
takes precedence, including before Chromium initializes its database there.
Uninstall checks both locations.

### Checking trust

`mkcert -status` reports the CA path, SHA-256 fingerprint, expiration, and
the results for each selected store and detected NSS profile. It only needs
the public CA certificate. It does not create a CA, read its private key, or
modify any trust store.

```sh
mkcert -status
TRUST_STORES=system,nss mkcert -status -json
```

`-status -json` writes one object with `schema_version` (currently `1`),
`ca`, and `stores` to stdout. `registered` reports whether the exact CA
occupies mkcert's managed entry. `trusted` reports the result of the store's
check. An independently installed CA can be trusted while its managed entry
is absent. The `verification` field identifies the check:

- `system_x509` verifies the CA against the current system roots. On
  macOS this uses the system's CA trust policy.
- `nss_ssl_ca` validates the CA at mkcert's nickname for SSL in the listed
  NSS database.
- `java_trusted_entry` checks for the CA as a trusted certificate entry in
  the selected Java `cacerts`. Applications using another Java truststore
  use that truststore's own configuration.

Unknown registration or trust is represented by `null`. A missing local CA,
an absent entry, or a store that does not apply is reported as a status. A
missing required tool, a corrupt CA, or a failed inspection returns a
nonzero exit code.

`-install` and `-uninstall` report results per store or NSS profile and
continue after a failure in another store. Both return a nonzero exit code
when any selected store fails. Rerun the command after resolving the
reported failure. An already removed entry is a successful no-op. On
Windows, mkcert removes only matching entries in the current user's store.
On macOS, removal clears the matching administrator trust setting.
NSS and Java helpers run with mkcert's current privileges. For a protected
NSS database or Java keystore, use the store's administrative procedure
with the system's trusted tool.

### Diagnosing trust

`mkcert -diagnose` inspects the same public CA and selected trust stores
as `-status` and adds reason codes and suggested next steps. It performs
no installation, CA creation, or access to the private signing key.

```sh
mkcert -diagnose
TRUST_STORES=system,nss mkcert -diagnose -json
```

`-diagnose -json` has its own schema version 1. The `ca` object and each
entry in `stores` expose a `reason_code` and, when applicable, a
`next_action`. Examples include `ca_missing`, `profile_missing`,
`tool_missing`, `permission_denied`, `inspection_timeout`, and
`trusted_elsewhere`. Exit status follows `-status`: inspection errors are
nonzero, while findings such as a missing CA, absent registration, or
inapplicable store can be reported successfully.

On macOS, both the administrator trust export and the CA policy check
use a 30-second timeout per subprocess. If a store check times out,
mkcert reports the timeout alongside the results from other stores.

On macOS, a `trust_policy_incomplete` result means the administrator
entry for this CA has default-only trust settings. Review the entry before
using `mkcert -install -repair-macos-trust` to replace those defaults with
the SSL and basic X.509 policies. The repair operates on the macOS system
store and preserves customized settings. Fresh installations use both
explicit policies in a single per-certificate update.

### Diagnosing a project

```sh
mkcert -diagnose -config mkcert.json
mkcert -diagnose -config mkcert.json -entry web -live -timeout 5s -json
```

Project diagnosis checks the active CA and selected trust stores, then
reports whether each certificate pair can be reused or needs issuance.
Repeat `-entry` to select specific entries. Diagnosis is read-only and
leaves the CA signing key unused.

Add `-live` to check the TLS endpoints declared by a schema version 2–5
project. Use `-verify-project -mtls` for endpoints that request configured
client credentials. The selection must include at least one endpoint. Entries without
endpoints still get a PEM check. Live checks share a network deadline of
`5s` by default. A `certificate_mismatch` finding means the server presented
a different leaf than the one in the project's PEM file. Reload the service
or check the certificate path it uses.

JSON schema version 1 reports `trust`, `entries` and, when requested and the
configuration can be read, `tls`. The `status` is `ready`, `action_required`,
or `failed`. Exit code `0` means a diagnosis was completed, even if it found
missing certificates, missing trust, or endpoint failures. Invalid input
and inspection errors are nonzero. Use `-check -config` or `-verify-project`
when a script needs to reject pending issuance or a TLS failure.

## Advanced topics

### Advanced options

```
	-cert-file FILE, -key-file FILE, -p12-file FILE
	    Customize the output paths.

	-client
	    Generate a certificate for client authentication.

	-ecdsa
	    Generate a certificate with an ECDSA key.

	-pkcs12
	    Generate a ".p12" PKCS #12 file, also known as a ".pfx" file,
	    containing the certificate and key with the legacy password "changeit".

	-csr CSR
	    Generate a certificate based on the supplied CSR. Conflicts with
	    all other flags and arguments except -install, -cert-file and -days.

	-days N
	    Limit the leaf lifetime to N days (1–823).

	-ensure [-json]
	    Reuse a valid pair of separate PEM certificate and key files.
	    Generate or renew the pair when needed.

	-plan [-json] NAME...
	    Preview the -ensure decision for a PEM pair.

	[-plan | -check] -config FILE [-entry ID]... [-json]
	    Apply, preview, or check the pairs in a project JSON configuration.

	-diagnose [-json]
	    Inspect local trust and report reasons and suggested next steps.
	-diagnose -config FILE [-entry ID]... [-live [-timeout DURATION]] [-json]
	    Inspect trust and project PEM files together. Add -live to check the
	    running TLS endpoints declared by a version 2–5 project.

	-export-ca [-overlap] [-cert-file FILE] [-json]
	    Export the active public CA and optionally the other root during overlap.

	-verify-tls HOST:PORT [-timeout DURATION] [-config FILE -entry ID] [-json]
	    Verify the TLS certificate a running service presents.

	-verify-project -config FILE [-entry ID]... [-timeout DURATION] [-json]
	                [-ca-bundle FILE -sha256 FINGERPRINT] [-mtls] [-wait]
	    Verify project TLS endpoints against the active CA or a pinned public CA.
	    Add -mtls for endpoints with client credentials and health paths.
	    Add -wait to wait for refused connections or stale server certificates.
```

CSR issuance accepts DNS, IP, email, and URI subject alternative names and
server, client, and email-protection extended key usages. CA requests and
unsupported critical extensions are rejected. A noncritical extension
outside the supported set is omitted from the issued certificate.
URI subject alternative names must omit passwords. CSR files are limited
to 1 MiB before PEM decoding.

> **Note:** You _must_ place these options before the domain names list.

#### Example

```
mkcert -key-file key.pem -cert-file cert.pem example.com '*.example.com'
```

### Short-lived certificates and reuse

The default leaf lifetime is two years and three months. The issuer's
expiration caps both the default and `-days`, including when signing a CSR.

```sh
mkcert -days 7 localhost
mkcert -ensure -json -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

`-ensure` compares the complete set of requested names, certificate uses,
key type, and current CA. It verifies that the key and certificate match.
The pair is renewed in the last 10% of its lifetime, up to 30 days before
expiration, when the current CA can let the new certificate last longer.
An existing pair that passes these checks can be reused with just the
public CA certificate. Creation or renewal requires the CA private key.
`-ensure` accepts separate PEM outputs. Regular issuance still generates a
new pair on each run. Concurrent separate PEM writers coordinate through
`.mkcert-ensure.lock` in their output directories.

`-ensure -json` writes one object to stdout with `schema_version` (currently
`1`), `action` (`reused`, `created`, or `renewed`), `cert_file`, `key_file`,
and `not_after` (RFC 3339). Diagnostic messages go to stderr.

### Previewing certificate changes

Use `-plan` with the same names and PEM options you would pass to
`-ensure`.

```sh
mkcert -plan -json -ecdsa -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

The plan reads the existing PEM pair and public CA. It does not initialize
the CA, read its signing key, create lock files, or check trust stores.
JSON schema version 1 reports an `action` of `create`, `renew`, `reuse`,
or `failed`, with the output paths, a `reason_code`, optional `ca_state`,
and `not_after` for the resulting certificate when available. An existing
pair also reports `current_not_after` and `renewal_window_start`.
Reasons include
`pair_missing`, `pair_incomplete`, `san_changed`, `signer_changed`, and
`renewal_due`. An inspection error exits nonzero. A planned change is
advisory. Issuance rechecks the pair while holding its output locks.

### Managing a project's certificates

Save a configuration such as `mkcert.json` alongside your project.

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
mkcert -check -config mkcert.json -json
mkcert -config mkcert.json -json
mkcert -config mkcert.json -entry api-client -json
```

Each entry needs a unique `id`, one or more `names`, and two distinct
output paths relative to the configuration file. Output directories must
already exist inside the project. Use paths that remain distinct when
compared case-insensitively. Set `client` to include client
authentication. Set `ecdsa` to use a P-256 leaf key. Omit `days` or set it
to zero for the default lifetime.

For editor completion and validation, copy the [v1 JSON Schema](schema/mkcert-project-v1.schema.json)
to the root of your workspace. In VS Code, associate it with `mkcert.json`
in `.vscode/settings.json`.

```json
{
  "json.schemas": [
    {
      "fileMatch": ["/mkcert.json"],
      "url": "./mkcert-project-v1.schema.json"
    }
  ]
}
```

The association lives in editor settings so `mkcert.json` contains only
mkcert configuration fields. With `-plan`, mkcert also checks names, unique
entry IDs, directory containment, and path aliases on your filesystem.

mkcert validates the entire configuration and its output paths before
writing any pair. One invocation uses the CA selected by `CAROOT` for
all entries. Apply reuses valid pairs, creates or renews other pairs
independently, and continues after individual failures. It can initialize
the local CA when needed. Configure system trust separately with
`mkcert -install`.

`-check` uses the same read-only decision as `-plan`. It exits with `0`
when all checked pairs are reusable, `3` when a pair needs to be created
or renewed, and `1` on a configuration or runtime error. Invalid flag
syntax uses exit code `2`. If any checked entry fails, the error takes
precedence over the need for issuance.

Repeat `-entry ID` to limit an apply, plan, or check to those IDs. mkcert
still validates the entire configuration, including output path conflicts
in unselected entries. Apply reads and writes certificates only for the
selected entries.

Project JSON output has `schema_version` 1, `mode` (`plan`, `check` or
`apply`), and an `entries` array in configuration order. Each entry has
the same fields as a single plan plus its `id`. In apply mode, `create`
and `renew` mean the new pair was written. A failed entry contains
`error`. Configuration errors abort before processing and are reported
on stderr.

### S/MIME

mkcert automatically generates an S/MIME certificate if one of the supplied names is an email address.

```
mkcert filippo@example.com
```

### Mobile devices

To trust the certificates on a mobile test device, export the public CA with
`mkcert -export-ca -cert-file rootCA.pem` and transfer that file to the device.

On iOS and iPadOS, install the certificate profile from Settings, then enable
full trust for that root in Certificate Trust Settings.
[Install a profile](https://support.apple.com/en-us/102400) ·
[Enable certificate trust](https://support.apple.com/en-ca/102390)

On Android, use a debug-only trust anchor in your app's Network Security
Configuration. The app can trust the exported public CA as a bundled
resource or use a CA that you installed in the device's user store.
[Android Network Security Configuration](https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa)

### Trusting a public CA on another computer

On the issuing computer, export the public CA and read
`ca.fingerprint_sha256` from `mkcert -status -json`. Send the public PEM to
the receiving computer and verify the fingerprint through an independent
trusted channel. Keep the CA signing key on the issuing computer.

```sh
mkcert -plan -trust-ca rootCA.pem -sha256 "$fingerprint" -json
mkcert -trust-ca rootCA.pem -sha256 "$fingerprint"
mkcert -plan -untrust-ca "$fingerprint"
mkcert -untrust-ca "$fingerprint"
```

Registration checks the SHA-256 digest of the certificate's DER encoding,
its validity period, and its self-signed CA signature. The preview lists
the target stores and their scopes. By default this workflow selects the
system store. Set `TRUST_STORES` to `system`, `nss`, `java` or a
comma-separated selection to choose which stores to inspect and register.
The Windows system store is scoped to the current user. The Linux and
macOS system stores use administrator privileges. NSS targets browser
profiles and Java targets the configured `JAVA_HOME` keystore.

Per-user receipts record the exact entries added. Removal loads those
receipts by fingerprint and revisits their recorded stores. Existing
entries and changes whose ownership could not be confirmed are preserved.
The JSON field `ownership` reports `owned`, `pending` or `unrecorded`.
Store errors are reported individually. Rerun the operation once the store
is available. The issuing CA and key stay at their existing `CAROOT`.

### Rotating a local CA

Start while the old CA is still valid and trusted in the selected stores.
Keep `CAROOT` set to the original issuing directory for each rotation,
including subsequent rotations. Choose a separate, empty or nonexistent
directory for each next CA. `mkcert -CAROOT` reports the active issuer's
directory, which may differ from the environment variable.

```sh
mkcert -rotate-ca prepare -next-caroot "$next_caroot" -json
mkcert -rotate-ca status -check-trust -json
mkcert -rotate-ca activate
mkcert -plan -config mkcert.json -json
mkcert -config mkcert.json
```

`prepare` puts the new CA and its key in the next directory and confirms
that both roots are trusted in the applicable selected stores. If it stops,
run `mkcert -rotate-ca prepare` again from the same original `CAROOT`. The
next CA keeps its signing key and any fingerprint already recorded.

`status` reports the saved rotation phase and active CA. Add `-check-trust`
to inspect both public roots in the selected and recorded stores without
reading signing keys or changing trust. Per-store results distinguish an
exact registration from effective trust, which can come from another
entry. A check failure returns a nonzero exit code and keeps the available
results and error details in the report.

The current state is saved under the fixed `CAROOT`. `status -json` reports
`base_caroot`, `generation`, and the `history` of previous completed
generations when present. Once the current generation is `retired`, run
`prepare -next-caroot NEW_DIR` again from the same `CAROOT` to start the
next generation. Each retirement record stays in its old CA directory.

To upgrade an existing version 1 rotation, run `mkcert -rotate-ca migrate`
with `CAROOT` pointing to its original directory. A single rotation can be
migrated in any phase. For a chain started from successive issuer
directories, finish all linked rotations before migrating from the first
directory. Migration preserves the active issuer and trust records. Older
binaries cannot open the migrated state at that `CAROOT`.

`activate` switches normal commands, including `-CAROOT`, `-ensure` and
`-config`, to the new CA. Reissue the affected certificates and reload your
development servers and clients. Before retiring the old trust, you can
switch issuance back with `mkcert -rotate-ca rollback`. Reapply your
certificate configuration and reload the consumers after rolling back.

```sh
mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
```

Retirement always requires the old CA's recorded fingerprint and removes
only confirmed public-CA registrations owned by this workflow. Existing
registrations made through other tools or the original `-install` command
are preserved. Both CA directories and signing keys are kept. Rollback is
available up to the start of retirement.

With `-config`, retirement first checks the endpoints declared by a [version 2
project](#verifying-project-endpoints) against the next CA and each entry's
issued leaf certificate. Repeat `-entry` to select entries and use `-timeout`
to change the shared network deadline. Every selected endpoint must verify
before trust is removed. JSON includes the endpoint results under
`service_verification`. The command rechecks the rotation state and CA
fingerprints before starting trust removal. For a retry after an interrupted
removal, use the same project entry IDs, certificate paths, and endpoint
addresses and names. The command checks the servers again. For a manual
cutover, run `retire` with only the old fingerprint after checking your
clients.

After retirement starts, `status -json` includes the last recorded outcome
for each checked store under `retirement`, including across retries.
`disposition` is `removed`, `already_absent`, `preserved_existing`,
`preserved_unconfirmed` or `recheck_required`. Use `-check-trust` to
check the current trust state after a removal or an external change.

### Guarding Compose CA retirement

For a [Compose project with Node trust probes](#checking-node-runtime-trust-in-ci),
`-require-project-ready` checks the rollout before removing the previous CA.
From the running example project, prepare the next CA and record the previous
fingerprint first. Export the overlap bundle while the rotation is prepared,
then recreate the Node service so it reads both CA certificates at startup.

```sh
mkcert -export-ca -overlap -cert-file certs/rootCA.pem
docker compose up -d --no-deps --force-recreate --wait frontend
mkcert -rotate-ca activate
mkcert -deploy-project apply -config project.json -timeout 15s
mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config project.json \
  -require-project-ready -timeout 15s -json
```

During an active rotation, apply accepts a previous-CA certificate for the
deployment baseline and requires the next CA for the completed deployment.
A successful apply records the rotation generation, Compose configuration,
and verified leaf fingerprints locally. Apply also refreshes this receipt
without a restart when all deployed certificates are already current.

Guarded retirement checks the receipt, every declared TLS endpoint, and every
Node trust probe against the next CA. A failed check leaves trust removal
pending. Add `-mtls` if the project declares mTLS endpoints. In that case,
the guard also checks that TLS rejects a client without a certificate.
After retirement, export the active CA bundle and recreate the Node service
to drop the previous CA from its trust.

### Verifying a running HTTPS service

Run this after reissuing certificates and reloading the server, before
retiring the old CA:

```sh
mkcert -verify-tls localhost:8443 -timeout 5s -config mkcert.json -entry web -json
```

The check opens one TLS connection using the named host and port. It
verifies the hostname, validity period and certificate chain against the
active mkcert CA. With `-config` and one `-entry`, it also compares the
server's leaf fingerprint with the entry's current certificate file. A
mismatch or failed handshake exits with status 1. JSON reports the reason
and any observed server certificate fingerprint and validity dates. The
network timeout covers name resolution, connection and TLS handshake.

### Verifying project endpoints

Use configuration version 2 to attach running HTTPS endpoints to a project
entry. Version 1 configurations continue to work with apply, plan, check,
and single-endpoint verification. To migrate a file, change `schema_version`
to `2` and add `endpoints` to the entries you want to verify. For editor
completion, point the workspace's `json.schemas` mapping at the standalone
[v2 JSON Schema](schema/mkcert-project-v2.schema.json).

```json
{
  "schema_version": 2,
  "entries": [
    {
      "id": "web",
      "names": ["localhost", "web.dev.test"],
      "ecdsa": true,
      "cert_file": "web.pem",
      "key_file": "web-key.pem",
      "endpoints": [
        { "address": "localhost:8443" },
        { "address": "127.0.0.1:9443", "server_name": "web.dev.test" }
      ]
    }
  ]
}
```

```sh
mkcert -verify-project -config mkcert.json -timeout 5s -json
mkcert -verify-project -config mkcert.json -entry web
```

Each `address` is a `host:port` to connect to. Bracket IPv6 addresses.
`server_name` defaults to the address host. Set it when a port forward or
proxy uses a different address from the certificate's DNS name. A DNS name
is sent as SNI, and the name or IP is checked against the certificate.
Every handshake also checks the active CA chain, validity period, and exact
leaf fingerprint from the entry's PEM certificate file.

mkcert reads the project configuration and active public CA once. It checks
only declared endpoints, with up to four concurrent TLS connections and one
shared network deadline that includes time spent waiting for a connection
slot. The default is `5s`. Repeat `-entry` to restrict the check to specific
IDs. Entries without endpoints are skipped unless explicitly selected, in
which case mkcert reports an error. The selection must include at least one
endpoint.
Verification uses the public CA without its signing key or changes to trust
stores. By default, mkcert also checks that each local leaf matches its PEM
private key. Use a pinned public CA bundle to verify with public leaf files
alone. With `-mtls`, verification uses the configured client key and sends
an HTTPS health request.

`-json` returns a report with `schema_version` 1 and a `results` array in
entry order, then in endpoint order within each entry. Each result identifies
its `project_id`, `endpoint`, and `server_name`, and includes a status, a
reason code, and available certificate fingerprints. The exit status is `0`
when all endpoints verify, `1` on command validation, configuration, or
verification failure, and `2` for invalid flag syntax. When one endpoint
fails, other endpoint results are still reported.

#### Checking mTLS and service readiness

Use [configuration version 3](schema/mkcert-project-v3.schema.json) to add
`client_entry` and `health_path` to an endpoint. Set `client: true` on the
referenced certificate entry and generate both pairs with `mkcert -config`.
For example, a web entry can declare this endpoint and refer to a separate
entry named `operator`.

```json
{
  "address": "localhost:8443",
  "client_entry": "operator",
  "health_path": "/ready"
}
```

```sh
mkcert -verify-project -config mkcert.json -entry web -mtls -json
mkcert -verify-project -config mkcert.json -entry web -mtls -wait -timeout 20s -json
```

`-mtls` reads the referenced client PEM pair, checks its `ClientAuth` usage
and selected CA, then verifies the exact server leaf before presenting the
client certificate. The server must request the certificate and return a
`2xx` response to a GET on the configured path over the same HTTP/1.1 TLS
connection. The report includes the client entry, health path, and available
HTTP status. A redirect is a health check failure.

Add `-require-client-cert` to also connect without a client certificate.
The check uses the same server name, exact leaf, and TLS version. It requires
a client-certificate request and a corresponding TLS rejection. An HTTP
response, including `403`, shows the TLS connection was accepted. A disconnect
or timeout leaves the result unconfirmed. JSON reports the outcome under
`without_client_certificate` for each checked mTLS endpoint. This option also
works with `-check-project-ready` and project-based CA retirement.

`-wait` retries refused connections and a different server leaf when its
hostname and chain already verify against the selected CA. All endpoints
share one `-timeout` and a four-connection limit. First attempts take
priority over retries. While other endpoints are queued, slow attempts
receive a share of the remaining time and can retry within the overall
deadline. The report includes the
attempt count and final result for each endpoint that was attempted. Hostname,
chain, configuration, and HTTP status failures are reported immediately.

For CA retirement, add `-mtls` to `-rotate-ca retire -config` when the
selected endpoints declare client authentication. An interrupted retirement
uses the original client entry, PEM paths, and health path when checking
whether the verification scope changed.

#### Verifying in a separate environment

On the issuing machine, export a public CA bundle and record the active
root's `fingerprint_sha256` from the JSON report.

```sh
mkcert -export-ca -overlap -cert-file dev-roots.pem -json
```

In Docker, WSL, or CI, provide the bundle, the project JSON, and the selected
entries' public PEM leaf files at their configured paths. Pass the expected fingerprint
through a trusted channel independent of the bundle.

```sh
mkcert -verify-project -config mkcert.json -json \
  -ca-bundle dev-roots.pem -sha256 "$MKCERT_ACTIVE_CA_SHA256"
```

The verifier trusts exactly the root whose DER certificate matches the
fingerprint, even when a different root appears first in a two-root bundle.
It still checks each TLS hostname and compares the server leaf with the
project's public PEM. With `-mtls`, also provide the selected client certificate
and key. `CAROOT`, the server keys, and the local trust stores are unused.

### Replacing certificates in Docker Compose

Use [project schema v4](schema/mkcert-project-v4.schema.json) to map certificate
entries to services in a local Compose project. The Compose file path is
relative to the project JSON. Each mapped service must bind-mount a directory
that contains both PEM files and publish a loopback TLS port. An unmapped entry
can still be managed by the ordinary project commands.

For example, a project file named `project.json` can contain:

```json
{
  "schema_version": 4,
  "compose_file": "compose.yaml",
  "entries": [
    {
      "id": "web",
      "names": ["localhost"],
      "cert_file": "certs/web.pem",
      "key_file": "certs/web-key.pem",
      "compose_service": "web",
      "endpoints": [{"address": "127.0.0.1:8443", "server_name": "localhost"}]
    }
  ]
}
```

In `compose.yaml`, mount the certificate directory so the container can see
replaced files when it restarts:

```yaml
services:
  web:
    image: nginx:alpine
    ports:
      - "127.0.0.1:8443:443"
    volumes:
      - ./certs:/certs:ro
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
```

Use this `nginx.conf`:

```nginx
events {}
http {
    server {
        listen 443 ssl;
        ssl_certificate /certs/web.pem;
        ssl_certificate_key /certs/web-key.pem;
        location / { return 200 "ready\n"; }
    }
}
```

Create the certificate directory, issue the initial pair, and start the
service once. To try a replacement, add a SAN such as `web.test` while
keeping `localhost`.

```sh
mkdir -p certs
mkcert -config project.json
docker compose -f compose.yaml up -d
mkcert -deploy-project plan -config project.json
mkcert -deploy-project apply -config project.json -timeout 15s
```

Apply checks the currently served certificates against the active local CA
before publishing replacement pairs. It restarts only services affected by a
replacement and verifies the new leaf fingerprints at their declared
endpoints. An unchanged plan checks the endpoints without restarting them. This workflow covers
already-running HTTPS services with working previous certificates. Use the
ordinary issuance and verification commands for initial setup and mTLS
endpoints. For CA changes, follow [guarded CA retirement](#guarding-compose-ca-retirement).

On failure, apply tries to restore and verify the previous certificates. If
an interruption or Docker failure leaves recovery pending, use the same
project and Compose configuration:

```sh
mkcert -deploy-project recover -config project.json -timeout 15s -json
```

The recovery journal and temporary copies of the previous leaf PEM pairs are
kept under the base `CAROOT` while recovery is pending. Keep that directory
private. Recovery checks the saved digests, preserves files changed outside
the deployment, and only restarts the recorded Compose services. Successful
deployment or recovery removes the journal and temporary copies.

### Checking Node runtime trust in CI

The [Compose example](examples/compose-node-readiness) uses
[project schema v5](schema/mkcert-project-v5.schema.json). The Node app uses
the same HTTPS request for its application route and its readiness route.
The readiness route reports the SHA-256 fingerprint of the API certificate
seen by the app. The CLI retrieves that report over loopback inside the
running Compose container and compares it with the referenced project leaf.
It also independently verifies the TLS endpoints declared in the project.

Run these commands from the example directory with ports 8443 and 8080 free:

```sh
mkdir -p certs
mkcert -config project.json
cp "$(mkcert -CAROOT)/rootCA.pem" certs/rootCA.pem
docker compose up -d --wait
mkcert -check-project-ready -config project.json -timeout 10s -json
```

Copy only the public CA certificate into the example. Node reads
`NODE_EXTRA_CA_CERTS` at process start. Recreate the frontend container after
replacing the bind-mounted CA file. On Windows PowerShell, use
`Copy-Item (Join-Path (mkcert -CAROOT) rootCA.pem) certs/rootCA.pem` for the
copy step.

For an existing app, declare each probe's `id`, Compose `service`,
loopback HTTP `port` and `path`, and the upstream certificate `entry`.
The route must return HTTP 2xx and JSON with `status: "ready"` and
`peer_leaf_sha256` from the app's authenticated upstream TLS connection.
For failures, return a non-2xx response with `status: "failed"` and a
`reason_code` such as `ca_untrusted` or `hostname_mismatch`.
`-check-project-ready` exits nonzero if any required check fails.
Its JSON distinguishes host TLS failures from Node runtime failures.
Use `-ca-bundle FILE -sha256 FINGERPRINT` for host verification with an
independently pinned public CA. The command leaves the Node app's trust
configuration untouched. `-timeout` applies separately to the TLS checks
and the Compose probe batch.

For example, a CI step can capture the report and retain the exit status:

```sh
mkcert -check-project-ready -config project.json -timeout 10s -json > readiness.json
```

### Exporting public CA bundles

`mkcert -export-ca` writes the active public CA as PEM. During CA
rotation, use the original `CAROOT` and add `-overlap` to include both
roots while the phase is `prepared` or `active`. Once retirement begins,
a new export contains only the active root. Both roots in an overlap
export must match their recorded fingerprints and be within their validity
period.

```sh
mkcert -export-ca -overlap -cert-file dev-roots.pem -json
NODE_EXTRA_CA_CERTS="$PWD/dev-roots.pem" node app.js
```

JSON identifies each public root by its SHA-256 fingerprint and marks
which root is active. If `-cert-file` is omitted, JSON also carries the
bundle under `pem`. Node.js reads `NODE_EXTRA_CA_CERTS` at launch.
For containers, mount the public file read-only and point the client at it:

```sh
docker run --rm \
  --mount "type=bind,src=$PWD/dev-roots.pem,dst=/certs/roots.pem,readonly" \
  curlimages/curl --cacert /certs/roots.pem https://dev.example.test
```

After retirement, export the bundle again. Start a new Node.js process
with the replacement bundle and recreate containers that bind-mount the
file so their mounts point to the new export.

### Using the root with Node.js

Node.js can use the system trust store when system CA support is enabled
in versions that support [`--use-system-ca`](https://nodejs.org/api/cli.html#--use-system-ca).
To add the selected mkcert CA to an individual Node.js process, set
[`NODE_EXTRA_CA_CERTS`](https://nodejs.org/api/cli.html#node_extra_ca_certsfile)
before launching it:

```
export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"
```

### Changing the location of the CA files

The CA certificate and its key are stored in an application data folder in the user home. You usually don't have to worry about it, as installation is automated, but the location is printed by `mkcert -CAROOT`.

If you want to manage separate CAs, you can use the environment variable `$CAROOT` to set the folder where mkcert will place and look for the local CA files.

If mkcert reports that a CA pair is incomplete or mismatched, restore the
matching certificate and private key from backup or explicitly choose a new
`CAROOT`. An existing private key on its own is preserved.

### Installing the CA on other systems

Export the public CA with `mkcert -export-ca -cert-file rootCA.pem`. With
no output file specified, `mkcert -export-ca` writes the PEM to stdout. You
can check the CA's SHA-256 fingerprint with `mkcert -status -json`.

- **Another machine or a Windows browser accessing a WSL server:** transfer
  the public `rootCA.pem` to the machine running the browser. Independently
  verify the fingerprint, then run
  `mkcert -trust-ca rootCA.pem -sha256 FINGERPRINT` on that machine.
- **A client running in a container:** mount the file into the container
  and use it with the client's CA setting, such as
  `curl --cacert /certs/rootCA.pem https://dev.example.test`.

Remember that mkcert is meant for development purposes, not production, so it should not be used on end users' machines, and that you should *not* export or share `rootCA-key.pem`.

## Preparing a fork release

Run `go vet -mod=readonly ./...` and `go test -mod=readonly ./...`.
Use `go test -race -mod=readonly ./...` on Linux and macOS.
To reproduce the release build locally, check out the release tag and run
`bash scripts/build-release.sh v2.2.1 /tmp/mkcert-release` on Linux. Use the
same tag as the script's version argument, a fresh output directory, and
the Go version pinned in the [release workflow](.github/workflows/release.yml)
(currently Go 1.27.4). The minimum for a source build is Go 1.26.0, and the
[test workflow](.github/workflows/test.yml) tests both versions. The script
checks the build host's binary version and the SHA-256 manifest for all
seven binaries.

Run **Prepare release** manually to build and validate the selected ref on
hosted Linux, macOS and Windows runners. A manual run uploads CI artifacts.
It checks the artifact hash, diagnostic schema, issuance plans, project
certificate reuse, public CA previews, bundle metadata and live TLS
verification.
The smoke logs identify the commit, asset name and SHA-256. Ubuntu and
macOS exercise CA rotation in the system trust store. Ubuntu also
exercises interruption recovery in a private mount namespace. Windows
reads the system store and exercises CA rotation in a disposable Java
keystore. All three check that existing unowned registrations are
preserved. The GitHub-hosted macOS runner disposes of the unrelated control
CA with its VM after the test confirms that the CA is still trusted. To
exercise Windows system-store writes, run the smoke test
on an interactive disposable Windows machine with
`MKCERT_TEST_DISPOSABLE_TRUST=1` and review the Windows approval dialog.

Pushing a version tag runs the same verification and creates or refreshes
a GitHub **draft** release after the checks succeed. Review the draft and
its assets, then publish it from GitHub Releases.

For stable versions, **Prepare release** checks both a fresh Homebrew
installation and an upgrade from the published formula on Intel and
Apple Silicon. It verifies the installed version and architecture and
checks that the upgrade preserves the existing `CAROOT`.

Publishing the latest stable release starts the
[Update release packages workflow](.github/workflows/packages.yml).
It checks the published checksums and asset digests, then verifies Homebrew
on both macOS architectures and Scoop on Windows. After all package checks
pass, it updates the formula and bucket together in one commit. The workflow
can also be run manually for the latest stable public release.
