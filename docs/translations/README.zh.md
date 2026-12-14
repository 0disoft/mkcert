# mkcert

[English](../../README.md) | [한국어](README.ko.md) | [Español](README.es.md) | **中文** | [Français](README.fr.md) | [हिन्दी](README.hi.md)

一款零配置、用于生成本地受信任开发证书的轻量工具。

本仓库是 [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert) 的 [0disoft 分支](https://github.com/0disoft/mkcert)（[提交对比](https://github.com/0disoft/mkcert/compare/FiloSottile%3Amkcert%3Amaster...master)）。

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

`mkcert -install` 会创建本地 CA 并将其安装到系统及浏览器的信任库中。`mkcert NAME...` 无需手动执行 OpenSSL 命令即可签发由该 CA 签名的终端证书。

> [!WARNING]
> 切勿泄露或共享 `rootCA-key.pem`——任何持有该私钥的人都可以拦截本机所信任的 TLS 流量。

## 安装

### macOS (Homebrew)

通过 SHA-256 校验安装 `mkcert-0disoft`，可与上游 `mkcert` 并存：

```sh
brew tap 0disoft/mkcert https://github.com/0disoft/mkcert.git
brew install 0disoft/mkcert/mkcert-0disoft
mkcert-0disoft -version
```

原有的 `CAROOT` 可直接继续使用。使用 `brew update && brew upgrade 0disoft/mkcert/mkcert-0disoft` 升级。

### Windows (Scoop)

```powershell
scoop bucket add 0disoft https://github.com/0disoft/mkcert
scoop install 0disoft/mkcert-0disoft
mkcert-0disoft -version
```

使用 `scoop update && scoop update mkcert-0disoft` 升级。

### 直接下载

从 [0disoft 最新发布版本](https://github.com/0disoft/mkcert/releases/latest) 下载对应平台的二进制文件及 `SHA256SUMS`（分支首个版本：[v0.14.0](https://github.com/0disoft/mkcert/releases/tag/v0.14.0)；`mkcert managed` 自 [v2.2.1](https://github.com/0disoft/mkcert/releases/tag/v2.2.1) 起提供）：

| 系统 | 资源后缀 |
| --- | --- |
| macOS | `darwin-arm64` (Apple Silicon), `darwin-amd64` (Intel) |
| Linux | `linux-amd64`, `linux-arm64`, `linux-arm` |
| Windows | `windows-amd64.exe` (x64), `windows-arm64.exe` (ARM64) |

使用 `sha256sum` / `shasum -a 256`（Windows 下为 `Get-FileHash -Algorithm SHA256`）校验哈希值，并在 macOS/Linux 上执行 `chmod +x`。

### 从源码构建

需要 **Go 1.26.0 或更高版本**（[go.mod](../../go.mod)）：

```sh
tag=v3.13.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### 浏览器 NSS 信任工具与上游包

- **NSS (`certutil`)**：`brew install nss` (macOS)、`libnss3-tools` (Debian/Ubuntu)、`nss-tools` (Fedora/RHEL)、`nss` (Arch) 或 `mozilla-nss-tools` (openSUSE)。
- **上游 `FiloSottile/mkcert`**：参阅[上游安装指南](https://github.com/FiloSottile/mkcert#installation)。

### 命令帮助与 Shell 自动补全 (v3.4)

使用 `mkcert -help` 查看概览，或请求单个托管命令的帮助。未初始化 CA 时也可以使用帮助。

```sh
mkcert managed renew --help
mkcert managed rollback --help
```

在当前 Shell 中运行对应命令。生成的脚本会同时为 `mkcert` 和 `mkcert-0disoft` 补全顶级标志、托管子命令及其选项。若按后者名称安装，请替换命令中的可执行文件名。

| Shell | 在当前会话中启用 |
| --- | --- |
| Bash | `source <(mkcert completion bash)` |
| Zsh | `autoload -Uz compinit && compinit && source <(mkcert completion zsh)` |
| Fish | `mkcert completion fish \| source` |
| PowerShell | `mkcert completion powershell \| Out-String \| Invoke-Expression` |

如需先审查脚本，可将输出重定向到文件，例如 `mkcert completion bash > mkcert.bash`。若要为字面主机名 `completion` 签发证书，请使用 `mkcert -- completion`。

## 本分支新增功能

| 功能 | 命令 |
| --- | --- |
| 检查本地 CA 信任与注册状态 | [`-status` 与 `-diagnose`](#检查与诊断信任状态) |
| 诊断信任状态、PEM 密钥对与实时端点 | [`-diagnose -config`](#诊断项目) |
| 预览并复用有效的 PEM 密钥对 | [`-plan`、`-ensure` 与 `-days`](#短期证书与复用) |
| 声明式项目配置清单 (v1–v5) | [`-config`、`-check` 与 `-entry`](#项目配置-v1v5) |
| 实时 TLS 与 mTLS 端点校验 | [`-verify-tls` 与 `-verify-project`](#验证实时-tls-与-mtls-端点) |
| Docker Compose 发布与 Node 就绪检查 | [`-deploy-project` 与 `-check-project-ready`](#docker-compose-发布与-node-就绪检查) |
| 跨机器公共 CA 信任与 CA 轮换 | [`-export-ca`、`-trust-ca`、`-rotate-ca`](#导出信任与轮换本地-ca) |
| 托管 PEM 部署与可恢复轮换 | [`mkcert managed`](#托管项目-v3) |

## 支持的根证书库

mkcert 管理 macOS/Windows 系统证书库、Linux `update-ca-trust`/`update-ca-certificates`/`trust`、Firefox (macOS/Linux)、Chrome/Chromium（在 Linux 上，M146+ 默认使用 `$XDG_DATA_HOME/pki/nssdb`，且 `~/.pki/nssdb` 优先）以及 Java `cacerts`（当设置了 `JAVA_HOME` 时）。

将 `TRUST_STORES` 设为由逗号分隔的 `system`、`nss`、`java` 或 `none` 列表，可限定要检查或更新的证书库范围。

## 检查与诊断信任状态

- **`-status`**：只读检查当前活动的公共 CA（路径、SHA-256 指纹、过期时间）及各信任库的 `registered` / `trusted` 状态（`-json` 输出 `schema_version: 1`）。
- **`-diagnose`**：在不读取私钥的情况下输出 `reason_code`（`ca_missing`、`profile_missing`、`tool_missing`、`permission_denied`、`inspection_timeout`、`trusted_elsewhere`、`trust_policy_incomplete`）和 `next_action` 操作提示。
  - 在 macOS 上，如果 `-diagnose` 报告 `trust_policy_incomplete`，请检查证书库条目并运行 `mkcert -install -repair-macos-trust`。

```sh
mkcert -status
TRUST_STORES=system,nss mkcert -diagnose -json
```

### 诊断项目

```sh
mkcert -diagnose -config mkcert.json
mkcert -diagnose -config mkcert.json -entry web -live -timeout 5s -json
```

检查当前活动的 CA、选定的信任库以及项目中各 PEM 对是否可复用（`-live` 还会探测 v2–v5 配置中的端点；诊断完成时退出码为 `0`，若需在待签发或 TLS 不匹配时使脚本失败，请使用 `-check -config` 或 `-verify-project`）。

## 短期证书与复用

终端证书的默认有效期为 2 年零 3 个月（受 CA 过期时间上限约束）。可通过 `-days N`（1–823）覆盖。

- **`-ensure`**：当 SAN、密钥类型、用途及 CA 均匹配且剩余有效期超过 10%（或 >30 天）时复用现有 PEM 对；否则以原子方式创建或续签（`.mkcert-ensure.lock`）。
- **`-plan`**：只读预览 `-ensure` 的结果（`create`、`renew`、`reuse`、`failed`），不会初始化 CA 或读取其私钥。

```sh
mkcert -plan -json -ecdsa -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
mkcert -ensure -json -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

## 项目配置 (v1–v5)

在 `mkcert.json` 中声明证书条目（路径相对于配置文件本身，且必须指向已存在的项目目录内部）：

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

| Schema | 新增内容 | 文件 |
| --- | --- | --- |
| v1 | 证书条目（`id`、`names`、`ecdsa`、`client`、`days`） | [v1 schema](../../schema/mkcert-project-v1.schema.json) |
| v2 | 供 `-verify-project` 使用的实时 `endpoints`（`address`、`server_name`） | [v2 schema](../../schema/mkcert-project-v2.schema.json) |
| v3 | mTLS 端点（`client_entry`、`health_path`） | [v3 schema](../../schema/mkcert-project-v3.schema.json) |
| v4 | Docker Compose 发布映射（`compose_file`、`compose_service`） | [v4 schema](../../schema/mkcert-project-v4.schema.json) |
| v5 | 供 `-check-project-ready` 使用的 Node 运行时信任探针 | [v5 schema](../../schema/mkcert-project-v5.schema.json) |

如需在 VS Code 中启用自动补全，请在 `.vscode/settings.json` 中将 `json.schemas` 映射到对应的 schema 文件。

### 验证实时 TLS 与 mTLS 端点

- **单个端点**：
  ```sh
  mkcert -verify-tls localhost:8443 -timeout 5s -config mkcert.json -entry web -json
  ```
- **项目端点 (v2+)**：
  ```sh
  mkcert -verify-project -config mkcert.json -timeout 5s -json
  ```
- **mTLS 与未认证拒绝检查 (v3+)**：添加 `-mtls` 以携带 `client_entry` 并验证 `health_path` 返回 HTTP `2xx`；添加 `-require-client-cert` 以断言 TLS 拒绝无客户端证书的请求；添加 `-wait` 以在 `-timeout` 内重试被拒绝的连接或尚未刷新的旧证书。
  ```sh
  mkcert -verify-project -config mkcert.json -entry web -mtls -require-client-cert -wait -timeout 20s -json
  ```
- **隔离环境 (Docker / WSL / CI)**：导出重叠/CA 证书包并通过 `-ca-bundle` 和 `-sha256` 固定其 SHA-256 指纹（无需 `CAROOT` 或服务端私钥）：
  ```sh
  mkcert -verify-project -config mkcert.json -ca-bundle dev-roots.pem -sha256 "$MKCERT_ACTIVE_CA_SHA256" -json
  ```

### Docker Compose 发布与 Node 就绪检查

在 v4 `project.json`（`compose_file` + `compose_service` + `endpoints`）中关联服务并绑定挂载证书目录：

```sh
mkcert -deploy-project plan -config project.json
mkcert -deploy-project apply -config project.json -timeout 15s
mkcert -deploy-project recover -config project.json -timeout 15s -json
```

`apply` 会校验现有证书、仅更新并重启发生变更的服务、验证实时端点，并在失败时自动回滚（恢复状态保存在基础 `CAROOT` 下）。

对于 v5 Node 就绪探针（`examples/compose-node-readiness`），运行：

```sh
mkcert -check-project-ready -config project.json -timeout 10s -json > readiness.json
```

## 导出、信任与轮换本地 CA

- **导出公共 CA**（`-overlap` 会在轮换期间同时包含当前根证书与下一个根证书）：
  ```sh
  mkcert -export-ca -cert-file rootCA.pem
  mkcert -export-ca -overlap -cert-file dev-roots.pem -json
  ```
- **跨机器信任公共 CA**（将 `rootCA-key.pem` 保留在签发主机上）：
  ```sh
  mkcert -plan -trust-ca rootCA.pem -sha256 "$fingerprint" -json
  mkcert -trust-ca rootCA.pem -sha256 "$fingerprint"
  mkcert -untrust-ca "$fingerprint"
  ```
- **零停机本地 CA 轮换**（将 `CAROOT` 保持在原目录，并指定一个空的 `--next-caroot`）：
  ```sh
  mkcert -rotate-ca prepare -next-caroot "$next_caroot" -json
  mkcert -rotate-ca status -check-trust -json
  mkcert -rotate-ca activate
  mkcert -config mkcert.json # Reissue leaf certs and reload servers
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - 在 `retire` 之前可使用 `mkcert -rotate-ca rollback` 回退签发；使用 `mkcert -rotate-ca migrate` 升级 v1 轮换状态。
  - 在 `-deploy-project apply` 之后为 `retire` 添加 `-require-project-ready`（适用时可加 `-mtls`），即可把 Compose 端点和 Node 信任探针作为退出的前置条件。

## 托管项目 (v3)

`mkcert managed` 将每次部署代际存储在显式状态目录（`--state`、`--ca`、`--project`）中，并以只读方式挂载到 Compose 容器的 `/run/mkcert`（`tls.crt`、`tls.key` 和 `ca.pem`）。现有的 [v6 清单](../../schema/mkcert-project-v6.schema.json) 仍可正常工作。新授权中心默认使用 v3。如需多个文件目标以及最多一个共享同一代际的 Compose 项目，请使用 [v7](../../schema/mkcert-project-v7.schema.json)。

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

每个文件目录都会收到其所选证书以及一份 v1 `deployment.json`。检查项通过 ID 引用部署；Compose 检查的 `target` 用于选择绑定。默认情况下，`apply`、`resume` 和 `rollback` 作用于整个项目。删除或移动活动文件目标前请先取消注册。

在 [v3 报告](../../schema/mkcert-managed-report-v3.schema.json) 中，请读取 `operation` 而非 `action`，即使只有一个项目也要使用 `authority.projects[ID]`。每个条目都有自己的 `revision` 和可选的 `pending_plan`。当另一个项目等待批准时，独立部署仍可运行。存在冲突的文件目录和 Compose 项目会被预留。CA 轮换会等待挂起的部署完成。计划的有效性取决于 CA 纪元（epoch）以及所选项目的修订版和当前活动代际。

### 启动文件部署 (v3.9)

在新的项目目录中运行。对于已有授权中心可跳过 `init`。将 `PLAN_ID` 替换为 `plan` 输出的 ID。这些步骤不会安装信任。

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

- `scaffold` 会校验并创建新清单，并拒绝覆盖现有文件。默认的 `file` 预设会写入包含证书 `api`（默认名称 `localhost`）的 v6 项目；`multi` 使用带 `local-tls` 和 `worker-tls` 的 v7；v6 `compose` 预设期望 `compose.yaml` 中存在 `web` 服务；v6 `mtls` 预设会添加客户端证书和经过认证的 `/health` 检查。两种检查均使用 `127.0.0.1:8443`。应用前请按需调整服务、名称和端口。
- `context show` 和 `context clear` 用于检查和清除用户配置目录（`mkcert-0disoft/context.json`）下的默认值。默认值跨目录应用于支持 `--state` 的命令，显式参数优先。同时提供 `--state` 和 `--ca`，或使用 `--no-context`，会绕过所有默认值。切换状态目录或 CA 会清除已保存的项目。`--all`、退役以及按计划查询状态会忽略它。`unregister` 需要显式指定项目。继承的目标会打印到 stderr。
- `resolve` 从受信任的部署目录读取选定代际，校验 PEM 密钥对、指纹和签发者签名，并在不含私钥内容的情况下打印绝对路径。空的 `deployment_id` 表示卸载该密钥对。`--watch` 等待首个清单并以 JSON 行形式流式输出变更快照；轮询（默认 1s，最小 100ms）可能会错过短暂阶段，无效材料会导致流以错误结束。在 PATH 中包含 `mkcert` 时的一次性加载示例见 [Node.js](../../examples/resolve/load.mjs)、[Go](../../examples/resolve/main.go) 和 [Python](../../examples/resolve/load.py)。

### 部署策略与审计报告 (v3.8)

[Schema 8](../../schema/mkcert-project-v8.schema.json) 在 v3 状态上扩展了 v7。要启用它，请将 `schema_version` 设为 8 并添加以下任一或两个字段。该片段假定存在目标 `local` 和 `gateway` 以及四个已有 `external_tls` 检查。策略项目请使用 v3.8 或更高版本；现有 v6 和 v7 清单无需修改。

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

将 `PLAN_ID` 替换为返回的计划 ID。`rollout` 至少需要两个目标，每个目标恰好分配一次。阶段及其目标按顺序执行，且每项已配置的本地检查都必须通过。`observe` 会等待一个正的 Go 时长并在结束时再次检查该阶段。`require_previous_healthy` 会在继续之前再次检查前一阶段。文件目标在整份计划提交前会将候选内容暴露在 `staged` 下；Compose 阶段会收敛绑定到该目标的每个服务。

使用 `rollback_stage` 时，失败的阶段会按逆序恢复其已触及的目标。修复原因后使用 `managed resume --state STATE --ca dev --plan PLAN_ID` 完成恢复并使用同一候选重试。`rollback_all` 会回滚整个计划；完全回滚后请使用新计划。手动 `--deployment` 选择不能覆盖策略顺序。自 v3.13 起，托管 mTLS CA 轮换请保留 `rollout` 并用 `rotation-plan` 检查顺序。

`approval` 策略会自动门控部署，包括 `renew --apply` 和 `watch --apply`。将每个外部检查恰好分配给一个必需条目或分组。每个分组统计来自不同验证器密钥的有效签名。上例需要 `primary` 外加 `remote` 中的两个不同密钥。退出码 4 表示候选正等待证明。请使用下面的质询、证明、提交和恢复步骤。已签名的项目摘要覆盖两项策略；修改项目或候选会使旧批准失效。CA 退役仍需要每个证书的实时覆盖。未配置批准策略时，`--require-external-tls` 仍要求所有外部检查。

`history` 列出保留的计划，包括已退役项目。`inspect` 选择单个计划。在 `audit.plans` 中，可结合阶段、阶段结果、证明状态和执行耗时对比旧指纹与候选指纹。已回滚的候选可能不再在线。耗时记录自 v3.8 执行的操作开始；旧记录会省略未知值。修剪历史记录会连同计划一起移除执行记录。

### 采样观察、批量批准与恢复预览 (v3.12)

如需重复检查，请选择 [Schema 9](../../schema/mkcert-project-v9.schema.json) 并在 `rollout.stages` 中使用以下阶段。若仅在结束时检查一次，请保留 v8 的 `observe`。每个阶段只能二选一。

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

初始部署检查单独运行。本例从第 5 秒起对该阶段采样 12 次。每次采样都会检查已部署的文件或 Compose 状态以及已配置的本地探针。最后一次采样落在时长边界处（即使最后一个间隔未满）。错过的间隔计为一次失败。连续第三次失败或无法达到最小成功次数会触发既定的失败策略。连续失败允许次数默认为 0。请使用不超过总时长的正间隔，最多 10,000 次采样。被中断的窗口在恢复时会完整重启。查看 `plan.stage_runs[].observation` 了解统计计数。

```sh
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --outstanding --out-dir challenges
mkcert managed attest --challenge-dir challenges --key verifier.key --out-dir proofs
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof-dir proofs
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation resume --format table
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation rollback --format table
```

- 每个计划使用专用目录。将质询传输到验证器主机并返回签名的 JSON 文件。在每台验证器密钥所属主机上运行一次 `attest`；它会跳过属于其他密钥的质询。将私钥保留在验证器主机上。原有的单文件命令仍然有效。
- `--outstanding` 复用未过期的质询并排除已满足的检查。每个质询有效期为 15 分钟。替换已过期质询时请使用全新输出目录。不同内容的文件绝不会被覆盖。提交前会校验整个目录，并接受完全相同的重复项而不会重复计数。查看 `batch.approvals` 了解剩余要求。就绪后运行 `managed resume --state STATE --ca dev --plan PLAN_ID`。
- 恢复预览适用于部署计划。它们会检查已保存状态与本地产物，而不会联系实时服务或修改计划。查看 `diff.recovery` 了解产物状态、阻塞项、批准影响和阶段补偿。允许时可用 `--deployment ID` 选择手动发布目标。完整回滚包含早期阶段。实际执行期间仍会运行实时检查。

### 执行历史 (v3.10)

```sh
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20 --cursor TOKEN
mkcert managed history --state ./state --ca dev --operation rollback --limit 10
```

- 不指定限制时，`history` 仍返回全部匹配项。可将 `--limit` 设为 1–1000，并使用相同过滤条件把 `audit.next_cursor` 作为 `TOKEN` 传入；无游标表示最后一页。这是一个实时视图，两次请求之间更新的计划位置可能移动。
- 已执行计划排在前面（最新运行优先），随后按创建时间排列未执行计划。`--since` 接受如 `30d` 或 `24h` 等正时长，并排除无日期计划。`--operation` 匹配计划类型（`deploy`、`retire`）或最新动作（`apply`、`resume`、`rollback`）。`--status` 匹配计划阶段或最近一次运行结果（`success`、`failed`、`awaiting_external`）。
- 新的执行会在 `plans/PLAN_ID.json.events/` 下按执行 ID 使用单个原子 JSONL 分段，每段上限 1 MiB。旧版 `.json.runs` 数组仍可读取；早期版本无法看到新事件。可丢弃的 `history-index/` 缓存会按需重建，升级后的首次查询可能会读取所有保留计划。
- 请独立检查 `deployment_status` 和 `audit_status`。若命令以 `audit_write_failed` 退出且部署状态为 `complete`，说明部署已经提交；重试前请检查 `managed status --plan PLAN_ID`，并单独修复审计存储。外部批准仍使用退出码 4。

### 渐进式部署 (v3.2)

对于至少包含两个目标的 v7 项目，先从常规部署计划开始。下例先暂存文件使用方并回滚它，然后再从同一候选部署两个目标。

```sh
mkcert managed apply --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed status --state STATE --ca dev --plan PLAN_ID
mkcert managed rollback --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment gateway
```

按部署 ID 读取 `plan.rollout`。处于 `staged` 阶段的成功步骤会保留项目预留状态；文件使用方此时应已在提供暂存代际。不带选择器运行 `resume` 可处理所有剩余目标。最后一步会在提交或外部批准前重新检查整个项目。在等待批准期间回滚某个目标会清除先前证据；推进前请重复完成被中断的目标回滚。

提交后仅支持整项目回滚。如需 mTLS 信任重叠，请使用整项目 `apply` 或声明式发布策略。更改 Compose 目标需要整项目 `apply`。一旦创建渐进式计划日志，请确保所有写入方保持在 v3.2 或更高版本。

### 迁移托管 v2 授权中心

停止写入方、备份原始状态并完成挂起的计划及 CA 轮换。为每个 CA 使用一个独立且不存在的目标根目录运行一次。妥善保护两份私钥副本。

```sh
mkcert managed upgrade --state OLD --ca dev --check
mkcert managed upgrade --state OLD --ca dev --out NEW
mkcert managed upgrade --state NEW --ca dev --verify
```

将 OLD 保留在原路径以维持已有挂载与迁移记录。传输会冻结 OLD 并保留 CA 身份及部署历史。若传输中断，可使用相同的 `--out` 重试。重新创建尚未应用的计划。如需在修改迁移后的授权中心或启动部署前退回，请运行 `mkcert managed upgrade --state NEW --ca dev --revert`。提交更改后请继续使用 NEW。现有 v2 状态在迁移前保持传统模式；仅在创建传统状态时使用 `init --compat-v2`。

### 注册前验证

```sh
mkcert managed validate --config project-v6.json
mkcert managed validate --config project-v6.json --ca dev --compose
```

在初始化 CA 或创建状态目录前运行此只读检查。除非通过 `--ca` 指定预期 ID，否则使用清单中的 `ca_id`。添加 `--compose` 可解析 Compose 配置并检查所引用服务是否存在。JSON 报告包含 `validation.compose_status`。对于无效输入，命令以非零退出码退出，并在可识别证书、目标或检查项时报告 `reason_code`、`validation.field` 和 `validation.resource_id`。实时 TLS 与应用就绪状态在部署期间检查。

### 体验 Compose 示例

在释放端口 `8443` 和 `8080` 后复制 [examples/compose-node-readiness](../../examples/compose-node-readiness)（将 nginx 证书路径设为 `/run/mkcert/tls.crt` 与 `/run/mkcert/tls.key`；若通过 Homebrew/Scoop 安装，请将 `mkcert` 替换为 `mkcert-0disoft`）：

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

- 使用 `mk status --plan PLAN_ID` 查看状态，使用 `mk resume --plan PLAN_ID` 继续中断的执行，或使用 `mk rollback --plan PLAN_ID` 恢复上一代际。
- **增量 Compose 发布**：未变更的证书通过 `certificate_artifacts` 复用。托管 `apply` 仅在需要签发证书时读取 CA 私钥，并在提交部署前对实时服务运行已配置的检查。`--parallel N`（默认 `2`，最大 `4`）控制并发度，`--group GROUP_ID` 允许在 `resume` 前仅对失败的依赖组执行 `rollback`。
- **共享 CA**：使用不同的 `--project ID` 值将多个清单注册到同一个 `--ca` 下（`authority.projects` 会追踪各个项目）。

### 部署到本地应用

对于直接运行在同一主机上的应用，请为项目分配相对于其清单的专用 `file_target` 目录。首次认领时该目录必须为空。请将其排除在源码版本控制之外，并授予应用读取权限。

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

使用常规的 `register`、`plan` 和 `apply` 命令。让应用将 `local-tls/deployment.json` 作为单一快照读取，并为两个 PEM 路径使用同一代际。Schema 版本为 `1`。当状态为 `staged` 或 `reverting` 时加载 `staged`，以便实时检查看到候选证书；当状态为 `active` 时使用 `active`。选定代际为 `null` 表示没有可加载的托管密钥对。当选定的 `deployment_id` 变更时重新加载。相对于 `local-tls` 解析 `certificates.api.cert_file`、`certificates.api.key_file` 和 `ca_file`。CA 文件包含签发者的公共证书。

可选的 `host` 检查会请求 `http://127.0.0.1:8080/ready`。让应用自行发起 HTTPS 请求并返回 HTTP 200 及 `{"status":"ready","peer_leaf_sha256":"<observed SHA-256 fingerprint>"}`。mkcert 会将该指纹与已签发证书进行比对。每项 `host` 检查还需要同一证书的 TLS 检查。

`resume` 会保留已暂存的部署 ID。`rollback` 将清单切换回上一个已验证代际，或在回滚首次部署后切换为 `inactive`。文件使用方退役后，取消注册会停用清单。导出的代际保留在目标目录中供文件使用方和回滚使用。

### 检查并应用证书续签

```sh
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --check
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --apply
```

`--check` 会在 `renewal.certificates` 中报告每个证书的动作、原因、当前过期时间和续签窗口。它仅需要 CA 的公共证书。退出状态 `0` 表示所有证书均可复用，`3` 表示一个或多个需要签发，`1` 表示检查被阻塞或失败。当 CA 仅注册了一个项目时可省略 `--project`。

可从调度器或 CI 任务中直接运行 `--apply` 执行单次续签。证书均可复用的项目不需要生成新计划、产物或调用 Compose。需要签发时，命令会返回常规部署计划 ID 并应用它（配置了文件发布和实时检查时一并执行）。对挂起计划请使用 `managed resume --plan ID` 或 `managed rollback --plan ID`。在 CA 轮换进行期间，报告会包含 `renewal.rotation_ca_sha256`。仅更改配置及 CA 轮换请使用常规部署工作流。

对于共享 CA，可添加 `--all` 以报告或续签每个已注册项目：

```sh
mkcert managed renew --state STATE --ca dev --all --check --parallel 2
mkcert managed renew --state STATE --ca dev --all --apply
```

`renewal.projects` 按项目 ID 顺序列出结果，包含各项目的证书决策及适用的计划 ID。只读检查会使用最多 `--parallel` 个并发评估报告所有项目。任何错误优先于退出码 `3`。`apply` 一次处理一个项目，并在首个失败或待批准处停止。已完成项目保持提交，后续项目标记为 `not_run`。使用 `resume` 或 `rollback` 处理挂起计划后，再次运行批处理重新评估当前状态。

在 `renew --apply` 中添加 `--require-external-tls` 可要求对该次运行创建的每次部署进行批准。此模式下需要续签的项目必须配有 `external_tls` 检查。退出码 `4` 标识正在等待的计划。

### 监控续签窗口与部署 (v3.7)

```sh
mkcert managed watch --state STATE --ca dev --all --live --once
mkcert managed watch --state STATE --ca dev --project app --events jsonl
mkcert managed watch --state STATE --ca dev --all --parallel 2 --apply
```

`watch` 在 v3 状态上以前台方式运行。先用第一条命令进行一次性检查。仅 `--apply` 会启用签发与部署（包括首次签发）。`--all` 包含新注册的项目。如需限定范围，请选择 `--project ID`，对于单项目授权中心可省略两者。使用 Ctrl+C 停止；系统重启后重新运行该命令可立即重新评估。

- 各项目以最多 `--parallel` 个工作线程（默认 2，范围 1–4）独立运行。Watch 会在最早的续签窗口或下一次轮询（`--interval 5m`，最小 1s）时唤醒。失败将按指数退避重试，从 1s 到 5 分钟与轮询间隔二者中的较小值。CA 轮换会阻塞续签。
- `--live` 还会检查已提交的文件代际、Compose 配置与容器就绪状态，以及对照已保存终端指纹的本地 TLS/mTLS 检查。仅凭配置漂移绝不会触发重新部署。中断的计划需单独处理。挂起部署会跳过活动代际检查。
- 为 `--apply` 添加 `--require-external-tls` 可要求新部署提供外部证明。Watch 绝不会批准或恢复挂起计划。`approval.overdue` 会在超过 `--approval-timeout`（默认自计划文件最后更新起 24h）后标记未决检查。使用 `managed doctor` 检查，并按正常质询、提交和恢复流程处理。
- 标准输出遵循 [JSON Lines 事件 Schema](../../schema/mkcert-managed-watch-v1.schema.json)。同一进程内未变化的观察结果会被抑制。CI 中请使用 `--once`。退出码优先级依次为：失败或漂移 (1)、待批准含已就绪可恢复 (4)、需要签发或即将过期 (3)、成功 (0)。

### 持久化监控与用户服务 (v3.11)

```sh
mkcert managed watch --state STATE --ca dev --all --persist --once
mkcert managed events --state STATE --ca dev --project app --since 24h
mkcert managed events --state STATE --ca dev --cursor 42 --follow
```

- `--persist` 会在打印前将项目检查点与 JSONL 事件历史提交到授权目录下的 `watch.json`。每个事件都有一个 `event_id` 以及该授权中心内递增的 `sequence`。重启后会立即复查当前证书与状态。匹配的检查点会恢复去重抑制与用于重试的失败计数。无变化的 `--once` 检查可能不输出任何内容，同时保留其退出码。
- 每个消费方保存其最后处理的序号，并将其作为独占 `--cursor` 传入（替换上例中的 42）。`--follow` 每秒轮询一次。保留策略为 7 天，最多 4,096 个事件，含检查点最大 8 MiB；旧记录在写入时裁剪。过期游标会返回错误，省略游标可重放可用历史。项目过滤会排除授权中心级全局事件。
- 调度器会在截止时间前最多 5%（上限 30s）分散执行定期检查，并至少每 5 分钟（若配置间隔更短则按该间隔）刷新注册表。发布仍会检查当前修订版与资源占用。每个授权中心仅运行一个连续或持久化监控器。

```sh
mkcert managed service install --state STATE --ca dev --all --dry-run
mkcert managed service install --state STATE --ca dev --all
mkcert managed service status --state STATE --ca dev
mkcert managed service uninstall --state STATE --ca dev
```

请从稳定的二进制路径安装。用户服务会通过 Windows 任务计划程序、macOS LaunchAgent 或 Linux systemd 用户管理器立即启动并在登录时自启。它会固定绝对路径、运行时忽略已保存上下文，并始终持久化事件。使用 `--project ID` 代替 `--all` 可仅监控单个项目。安装前可用 `--dry-run` 预览。**只有为 `install` 添加 `--apply` 才会启用自动签发与部署。** 请先停止前台监控器。若需更改设置或移动二进制文件，请先卸载再重新安装。移除服务会完好保留 CA、证书与事件历史。

### 并行续签独立项目 (v3.1)

在 v3 状态上使用 `--all --independent`，可在单个项目失败或等待批准时继续处理其余项目。每个项目单独提交。`--parallel` 限制并发项目数（默认 2，范围 1–4）。CA 轮换仍会阻塞续签。

```sh
mkcert managed renew --state STATE --ca dev --all --independent --apply --parallel 2 --require-external-tls
mkcert managed renew --state STATE --ca dev --all --independent --check
mkcert managed renew --state STATE --ca dev --all --independent --resume-ready
```

读取每个 `renewal.projects[]` 条目中的 `project_id`、`plan_id` 和 `approval.outstanding_checks`。对每项未决检查运行下文的质询、证明和提交步骤。重复执行 `apply` 会保留挂起计划。`check` 会报告 `approval.ready` 而不会提升暂存证书。

`--resume-ready` 会考虑该 CA 下**所有**已在等待外部验证的部署，包括单独启动的计划。它不会创建新计划，而是重新校验证明和本地检查，并使用每个已保存计划的选项。使用 `resume --plan ID` 可将范围限定为单个计划。中断的部署请通过 `resume` 或 `rollback` 单独处理。

查看 `summary` 了解统计计数。`ready_to_resume` 是 `awaiting_external` 的子集。退出码优先级为：失败 (1)、待批准 (4)、检查时需签发 (3)、成功 (0)。部分成功绝不会撤销其他项目。

### 取消注册项目与修剪部署

取消注册项目前请移除其 Compose 容器或退役其文件使用方。对于仅文件部署的项目或缺少 Docker 引擎记录的旧版 Compose 部署，请在退役使用方后使用 `--confirm-inactive`。运行中或已停止的 Compose 容器、所检查引擎上的绑定挂载、挂起计划以及 CA 轮换均可能阻止取消注册。

```sh
mkcert managed unregister --state STATE --ca dev --project PROJECT_ID
mkcert managed prune --state STATE --ca dev
mkcert managed prune --state STATE --ca dev --apply
```

`prune` 会预览每个产物的处置方式。`--apply` 在刷新挂载清单后移除符合条件的 Compose 产物。活动部署、复用的 PEM 目录、可恢复计划和回滚产物会保留。仅文件部署以及没有匹配 Docker 引擎记录的产物会保持原位。清理前请将托管 Compose 文件保留在所记录引擎的生命周期内，并完成任何手动容器更改。历史计划仍可通过 `status --plan` 查询。

### 预览与诊断托管项目 (v3.6)

```sh
mkcert managed diff --state STATE --ca dev --project app --format table
mkcert managed doctor --state STATE --ca dev --all --format summary
mkcert managed status --state STATE --ca dev --project app --deployment local --format json
```

在 v3 状态上，`diff`、`doctor` 和 `status` 支持 `--format json|table|summary`，默认仍为 JSON。自动化请使用 [v3 报告 Schema](../../schema/mkcert-managed-report-v3.schema.json)。这些检查不会签发证书、保存计划或启动服务；由于会获取授权中心锁，耗时较长的检查可能会延迟写入。

- `diff` 预览已注册配置的完整应用效果。可选择一个项目，单项目 CA 可省略 ID。添加 `--require-external-tls` 可预览受门控的计划。`--deployment ID` 过滤目标行与计数；证书决策和批准范围仍为项目级。即使所有证书都可复用，完整应用也会发布新的文件代际。Compose `converge` 列出为 Compose up 选中的服务；由 Docker 决定替换哪些容器，`detach` 会让旧服务继续运行。当 Compose 信息不可用时，即使退出码为 0，也请在继续前检查 `diff.unknown`。
- `doctor` 检查公共 CA、已记录信任位置、注册信息、证书决策、已保存产物、已发布文件代际、Compose 配置与容器就绪状态，以及包含外部证明在内的挂起计划。使用 `--all` 或 `--project ID`。挂起部署会与常规续签决策分开报告恢复或批准状态。每个问题都附带供审查的 `next_command` 参数数组。退出 0 表示未发现问题；带 `action_required` 的退出 1 表示需要审查结果。它不会测试实时 TLS 端点或签名私钥可用性。
- `status` 支持 `--project ID` 和/或 `--deployment ID` 过滤活动目标。使用 `--plan ID` 单独查询已保存计划。对于 v6 清单，默认目标 ID 为 `default`。

### 托管状态与历史 (v3.5)

独立续签会在各自项目锁下读取每个项目的快照。发布时会复查最新索引，仅写入发生变化的快照并原子替换索引。现有 v3 状态无需迁移即可使用。完整报告仍包含每个项目。

```sh
mkcert managed prune --state STATE --ca dev --history
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d --apply
```

任何历史选项都仅选择 v3 快照和已保存计划。请先预览。存在符合条件的条目时，查看 `prune.history` 了解 ID、大小和原因，查看 `prune.reclaimable_bytes` 了解预计总文件大小。使用 `--apply` 移除的计划将无法再通过 `status --plan` 查询。部署产物由普通 `prune` 单独管理。

单独使用 `--history` 会选择所有未受保护的记录。`--keep-generations N` 按项目分别为计划和快照保留最新的 N 个文件（包含受保护记录）。跨项目计划单独成组。`--older-than` 使用文件修改时间，接受整天（每天 24 小时）或 `12h` 等 Go 时长；组合使用时需同时满足两个条件才允许删除。活动快照、挂起和当前计划、回滚链以及检查 Compose 挂载所需的计划均受保护。清理会获取独占授权锁。

### 迁移旧版项目

停止旧版写入进程、备份原有状态，然后导入到托管状态目录中：

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### 部署完成前要求外部 TLS 证明

使用已登记的 Ed25519 `verifier_key` 注册一个或多个 `external_tls` 检查。规划部署时使用 `--require-external-tls`。初始应用会将服务切换到候选证书、运行已配置的本地检查，并以状态码 `4` 和阶段 `awaiting_external` 退出。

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

为每项外部检查提交最新证明。每个质询有效期为 15 分钟，并绑定部署计划、暂存代际与终端指纹。`resume` 会校验所有证明并在将代际标记为活动之前复查本地部署健康状况。等待期间，可通过 `managed rollback --plan PLAN_ID` 恢复上一代际。v3 计划需在两端主机均使用 v3。已签名的质询还会绑定 CA 纪元、项目修订版与部署 ID。

### 可恢复 CA 轮换 (v3.13)

```sh
mkcert managed rotation-plan --state STATE --ca dev --format table
mkcert managed rotate --state STATE --ca dev --apply
mkcert managed rotate --state STATE --ca dev --resume
mkcert managed rotate --state STATE --ca dev --resume --confirm-retire ROTATION_ID
```

1. 在 v3 状态上使用 `rotation-plan` 检查覆盖范围、依赖关系、挂起计划与已记录信任位置。阻塞项返回退出码 1。未来端点健康与外部批准单独列在 `rotation_plan.unconfirmed` 下。
2. 使用 `--apply` 启动一次。授权中心会在 `rotation-run.json` 中记录轮换 ID 和项目计划 ID。命令会准备下一个 CA、检查信任、激活它并按顺序迁移项目。若停在 `trust`，请在已记录位置核实新的公共根证书。可对预期存储使用 `managed trust --generation next`，或按下方说明分发公共重叠证书包。该工作流不会自动安装操作系统信任。
3. 中断后，修复报告的问题并使用 `--resume`。退出码 4 需要为返回的 `plan_id` 提供外部证明；请使用上文的 `challenge`、`attest` 和 `submit` 命令后再恢复。保持已注册项目集合不变。查看 `rotation.recovery`，并使用 `managed diff --plan PLAN_ID --operation rollback` 进行部署恢复。完整策略回滚需要新计划，将在下次轮换恢复时创建。
4. **停在 `awaiting_confirmation` 并确认所有消费方均已迁移。** 将 `ROTATION_ID` 替换为 `rotation.rotation_id` 以授权退役。确认状态在重试间持久化。命令会仅使用新根重新部署托管 mTLS 证书包，随后运行既有的退役检查并移除归属的旧信任。退役计划可能需要新的外部证明。检查 `rotation.phase` 是否等于 `complete`。

配备声明式发布策略时，Compose 会先同时加载两个根证书与旧终端证书。TLS 与客户端探针必须全部通过，新终端证书才会按策略顺序推进。请将任何导出同一 mTLS 证书的文件目标排在 Compose 目标之后；无关文件保留各自阶段顺序。信任重叠可在切换期间维持证书兼容性，但容器重启仍可能中断连接。在此工作流期间请保持所有写入方处于 v3.13 或更高版本。下文各独立 CA 命令仍可用于手动轮换。

### 托管 CA 轮换与外部 TLS 认证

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

在 `activate-ca` 之后，v3.2 可用以下轮换批处理替代上方的逐项目部署步骤。请在规划退役前运行它们。

```bash
mk renew --all --independent --rotation --check
mk renew --all --independent --rotation --apply --parallel 2
```

需要签发时 `check` 以退出码 3 退出。重复执行 `apply` 会验证已迁移产物而不会重复部署。为 `apply` 添加 `--require-external-tls` 可门控每次新部署。提交证明后，运行 `mk renew --all --independent --rotation --resume-ready`。退役仍作为独立计划保留并拥有自己的证明。

在共享 CA 下，退役最多同时检查 `--parallel` 个项目（1–4，默认 2），并按项目 ID 顺序在 `project_checks` 下报告结果。它在实时检查后会复查配置与证据，并依次移除信任条目。

若需在退役前要求来自外部 CI 运行器或远程主机的签名 TLS 验证：

1. 在验证端生成 Ed25519 密钥（`mkcert managed verifier-keygen --out verifier.key`），并将公钥 `verifier_key` 添加到 `project.json` 的 `external_tls` 检查项中。
2. 导出有效期为 15 分钟的质询：`mk challenge --plan RETIRE_PLAN_ID --project PROJECT_ID --check ci-tls --out challenge.json`。
3. 在验证端生成证明：`mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json`。
4. 提交并完成退役：`mk submit --plan RETIRE_PLAN_ID --proof proof.json && mk apply --plan RETIRE_PLAN_ID`。

### 托管 Compose 中的 mTLS

为客户端证书设置 `client: true`，在两侧服务上挂载 `/run/mkcert/ca.pem`，并配置包含 `target`、`client_certificate`、`client_target`、`health_path` 和 `client_probe`（`{ "port": 3000, "path": "/certificates/ready" }`）的 `tls` 检查。在 CA 轮换期间，mkcert 会在切换终端密钥对前自动执行重叠信任阶段。

## 更多选项与使用提示

将标志放在主机名之前（例如 `mkcert -key-file key.pem -cert-file cert.pem example.com '*.example.com'`）：

- `-cert-file FILE`、`-key-file FILE`、`-p12-file FILE`：自定义输出路径。
- `-ecdsa`：使用 P-256 密钥；`-client`：客户端身份认证证书；`-pkcs12`：输出 `.p12`（密码为 `changeit`）。
- `-csr CSR`：签发已有 CSR（最大 1 MiB；支持无密码的 DNS/IP/email/URI SAN）。
- **S/MIME**：传入邮箱地址（`mkcert name@example.com`）即可生成 S/MIME 证书。
- **Node.js**：在支持的 Node 版本中使用 `--use-system-ca`，或设置 `export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"`。
- **移动设备**：通过 `mkcert -export-ca -cert-file rootCA.pem` 导出 `rootCA.pem`。在 iOS/iPadOS 设置中安装并启用完全信任（[描述文件指南](https://support.apple.com/en-us/102400)、[信任指南](https://support.apple.com/en-ca/102390)），或在 Android 中配置调试信任锚（[网络安全配置](https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa)）。
- **`CAROOT`**：运行 `mkcert -CAROOT` 查看当前活动的 CA 目录；可通过 `CAROOT` 环境变量覆盖。

## 开发与发布

在仓库根目录使用 `go build .` 构建。[main.go](../../main.go) 将发布版本与进程流传入 [internal/app](../../internal/app)，由其处理 CLI 命令、状态持久化及部署工作流。

| 包 | 职责 |
| --- | --- |
| [certificate](../../internal/certificate) | 终端证书策略、指纹与复用决策 |
| [fileio](../../internal/fileio) | 输出路径检查、锁、暂存写入与平台权限 |
| [managed](../../internal/managed) | 项目与授权中心模型、Compose 依赖组与并行任务 |
| [truststore](../../internal/truststore) | 系统、NSS 与 Java 信任库操作 |
| [verification](../../internal/verification) | TLS 与 mTLS 探针、证书固定与 HTTP 健康检查 |

单元测试与代码位于同一目录。在根目录运行以下命令以覆盖所有包与[发布校验](../../tests)。

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# On Linux / macOS:
go test -race -mod=readonly ./...
```

- 发布产物通过 Go 1.27.5 运行 `bash scripts/build-release.sh <tag> /tmp/mkcert-release` 构建（[release.yml](../../.github/workflows/release.yml)）。
- Linux 发布冒烟测试会使用构建出的二进制文件配合 Compose 示例，验证初始发布、通过停止 frontend 中断第二次发布，并检查在 frontend 恢复后 `resume` 能激活同一暂存证书。
- 推送版本标签会在 Linux、macOS 和 Windows 上触发 **Prepare release** 并创建 GitHub 草稿版本；正式发布后会触发 [packages.yml](../../.github/workflows/packages.yml) 校验摘要并更新 Homebrew formula 与 Scoop manifest。
