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
tag=v2.2.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### 浏览器 NSS 信任工具与上游包

- **NSS (`certutil`)**：`brew install nss` (macOS)、`libnss3-tools` (Debian/Ubuntu)、`nss-tools` (Fedora/RHEL)、`nss` (Arch) 或 `mozilla-nss-tools` (openSUSE)。
- **上游 `FiloSottile/mkcert`**：参阅[上游安装指南](https://github.com/FiloSottile/mkcert#installation)。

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
| 托管 PEM 部署与可恢复轮换 | [`mkcert managed`](#托管项目-v2) |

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
mkcert -check -config mkcert.json -json   # 全部可复用返回 0，需要签发或续签返回 3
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
  mkcert -config mkcert.json # 重新签发终端证书并重载服务端
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - 在 `retire` 之前可使用 `mkcert -rotate-ca rollback` 回退签发；使用 `mkcert -rotate-ca migrate` 升级 v1 轮换状态。
  - 在 `-deploy-project apply` 之后为 `retire` 添加 `-require-project-ready`（适用时可加 `-mtls`），即可把 Compose 端点和 Node 信任探针作为退出的前置条件。

## 托管项目 (v2)

`mkcert managed` 将每次部署代际存储在显式状态目录（`--state`、`--ca`、`--project`）中，并以只读方式挂载到 Compose 容器的 `/run/mkcert`（`tls.crt`、`tls.key` 和 `ca.pem`）。使用 [project schema v6](../../schema/mkcert-project-v6.schema.json)。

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
# 将 PLAN_ID 替换为输出的 plan_id：
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- 使用 `mk status --plan PLAN_ID` 查看状态，使用 `mk resume --plan PLAN_ID` 继续中断的执行，或使用 `mk rollback --plan PLAN_ID` 恢复上一代际。
- **增量 Compose 发布**：未变更的证书通过 `certificate_artifacts` 复用；`--parallel N`（默认 `2`，最大 `4`）控制并发度；`--group GROUP_ID` 允许在 `resume` 前仅对失败的依赖组执行 `rollback`。
- **共享 CA**：使用不同的 `--project ID` 值将多个清单注册到同一个 `--ca` 下（`authority.projects` 会追踪各个项目）。

### 迁移旧版项目

停止旧版写入进程、备份原有状态，然后导入到托管状态目录中：

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### 托管 CA 轮换与外部 TLS 认证

```bash
mk prepare-ca
mk trust --generation next --stores system
mk export-ca --overlap --out dev-roots.pem
# 使用重叠证书包重载各消费方，然后执行：
mk activate-ca
mk plan
mk apply --plan DEPLOY_PLAN_ID
mk plan --operation retire
mk apply --plan RETIRE_PLAN_ID
```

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

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# 在 Linux / macOS 上：
go test -race -mod=readonly ./...
```

- 发布产物通过 Go 1.27.5 运行 `bash scripts/build-release.sh <tag> /tmp/mkcert-release` 构建（[release.yml](../../.github/workflows/release.yml)）。
- 推送版本标签会在 Linux、macOS 和 Windows 上触发 **Prepare release** 并创建 GitHub 草稿版本；正式发布后会触发 [packages.yml](../../.github/workflows/packages.yml) 校验摘要并更新 Homebrew formula 与 Scoop manifest。
