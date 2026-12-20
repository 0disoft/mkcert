# mkcert

[English](../../README.md) | **한국어** | [Español](README.es.md) | [中文](README.zh.md) | [Français](README.fr.md) | [हिन्दी](README.hi.md)

별도 설정 없이 로컬에서 신뢰하는 개발용 인증서를 간편하게 생성하는 도구입니다.

이 저장소는 [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert)의 [0disoft 포크](https://github.com/0disoft/mkcert)입니다 ([커밋 비교](https://github.com/0disoft/mkcert/compare/FiloSottile%3Amkcert%3Amaster...master)).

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

`mkcert -install`은 로컬 CA를 생성해 시스템과 브라우저 신뢰 저장소에 등록합니다. `mkcert NAME...`는 수동 OpenSSL 명령 없이 해당 CA로 서명된 리프 인증서를 발급합니다.

> [!WARNING]
> `rootCA-key.pem`을 절대 공유하지 마세요. 이 키를 가진 누구나 해당 머신이 신뢰하는 TLS 트래픽을 가로챌 수 있습니다.

## 설치

### macOS (Homebrew)

SHA-256 검증을 거쳐 업스트림 `mkcert`와 함께 `mkcert-0disoft`를 설치합니다:

```sh
brew tap 0disoft/mkcert https://github.com/0disoft/mkcert.git
brew install 0disoft/mkcert/mkcert-0disoft
mkcert-0disoft -version
```

기존 `CAROOT`를 그대로 사용할 수 있습니다. 업그레이드는 `brew update && brew upgrade 0disoft/mkcert/mkcert-0disoft`로 실행합니다.

### Windows (Scoop)

```powershell
scoop bucket add 0disoft https://github.com/0disoft/mkcert
scoop install 0disoft/mkcert-0disoft
mkcert-0disoft -version
```

업그레이드는 `scoop update && scoop update mkcert-0disoft`로 실행합니다.

### 직접 다운로드

[최신 0disoft 릴리스](https://github.com/0disoft/mkcert/releases/latest)에서 플랫폼에 맞는 바이너리와 `SHA256SUMS`를 다운로드하세요 (첫 포크 릴리스: [v0.14.0](https://github.com/0disoft/mkcert/releases/tag/v0.14.0), `mkcert managed` 도입: [v2.2.1](https://github.com/0disoft/mkcert/releases/tag/v2.2.1)):

| 시스템 | 에셋 접미사 |
| --- | --- |
| macOS | `darwin-arm64` (Apple Silicon), `darwin-amd64` (Intel) |
| Linux | `linux-amd64`, `linux-arm64`, `linux-arm` |
| Windows | `windows-amd64.exe` (x64), `windows-arm64.exe` (ARM64) |

`sha256sum` / `shasum -a 256` (Windows에서는 `Get-FileHash -Algorithm SHA256`)으로 체크섬을 검증한 뒤 macOS/Linux에서는 `chmod +x`를 적용하세요.

### 소스에서 빌드

**Go 1.26.0 이상**이 필요합니다 ([go.mod](../../go.mod)):

```sh
tag=v3.13.3
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### 브라우저 NSS 신뢰 도구 및 업스트림 패키지

- **NSS (`certutil`)**: `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch), 또는 `mozilla-nss-tools` (openSUSE).
- **업스트림 `FiloSottile/mkcert`**: [업스트림 설치 가이드](https://github.com/FiloSottile/mkcert#installation)를 참고하세요.

### 명령별 도움말과 셸 자동완성 (v3.4)

전체 사용법은 `mkcert -help`로 확인합니다. 관리형 명령의 필수 옵션과 사용 가능한 조합은 아래와 같이 확인하세요. CA를 초기화하지 않아도 됩니다.

```sh
mkcert managed renew --help
mkcert managed rollback --help
```

현재 셸에 맞는 줄을 실행하면 기본 옵션, 관리형 명령과 해당 명령의 옵션을 자동완성합니다. 스크립트는 `mkcert`와 `mkcert-0disoft`를 모두 지원합니다. 설치한 실행 파일의 이름이 `mkcert-0disoft`라면 아래 명령에도 해당 이름을 사용하세요.

| 셸 | 현재 세션에서 활성화 |
| --- | --- |
| Bash | `source <(mkcert completion bash)` |
| Zsh | `autoload -Uz compinit && compinit && source <(mkcert completion zsh)` |
| Fish | `mkcert completion fish \| source` |
| PowerShell | `mkcert completion powershell \| Out-String \| Invoke-Expression` |

스크립트를 먼저 확인하려면 `mkcert completion bash > mkcert.bash`처럼 파일로 저장하세요. 호스트 이름이 `completion`인 인증서를 발급하려면 `mkcert -- completion`을 사용하세요.

## 이 포크의 추가 기능

| 기능 | 명령어 |
| --- | --- |
| 로컬 CA 신뢰 및 등록 상태 확인 | [`-status`, `-diagnose`](#신뢰-상태-검사-및-진단) |
| 신뢰 상태, PEM 쌍, 실시간 엔드포인트 진단 | [`-diagnose -config`](#프로젝트-진단) |
| 유효한 PEM 쌍 미리보기 및 재사용 | [`-plan`, `-ensure`, `-days`](#단기-인증서-및-재사용) |
| 선언형 프로젝트 매니페스트 (v1–v5) | [`-config`, `-check`, `-entry`](#프로젝트-설정-v1v5) |
| 실시간 TLS 및 mTLS 엔드포인트 검증 | [`-verify-tls`, `-verify-project`](#실시간-tls-및-mtls-엔드포인트-검증) |
| Docker Compose 롤아웃 및 Node 준비 상태 | [`-deploy-project`, `-check-project-ready`](#docker-compose-롤아웃-및-node-준비-상태-점검) |
| 머신 간 공개 CA 신뢰 등록 및 CA 교체 | [`-export-ca`, `-trust-ca`, `-rotate-ca`](#로컬-ca-내보내기-신뢰-등록-및-교체) |
| 관리형 PEM 배포 및 재개 가능한 교체 | [`mkcert managed`](#관리형-프로젝트-v3) |

## 지원되는 루트 저장소

mkcert는 macOS/Windows 시스템 저장소, Linux `update-ca-trust`/`update-ca-certificates`/`trust`, Firefox (macOS/Linux), Chrome/Chromium (Linux M146+에서는 기본값이 `$XDG_DATA_HOME/pki/nssdb`이며 `~/.pki/nssdb`가 우선함), 그리고 Java `cacerts` (`JAVA_HOME` 설정 시)를 관리합니다.

검사하거나 업데이트할 저장소 범위를 제한하려면 `TRUST_STORES`에 `system`, `nss`, `java`, `none`을 쉼표로 구분해 지정하세요.

## 신뢰 상태 검사 및 진단

- **`-status`**: 활성 공개 CA (경로, SHA-256 지문, 만료일) 및 저장소별 `registered` / `trusted` 상태를 읽기 전용으로 확인합니다 (`-json`은 `schema_version: 1`을 출력합니다).
- **`-diagnose`**: 개인 키에 접근하지 않고 `reason_code` (`ca_missing`, `profile_missing`, `tool_missing`, `permission_denied`, `inspection_timeout`, `trusted_elsewhere`, `trust_policy_incomplete`)와 `next_action` 힌트를 함께 제공합니다.
  - macOS에서 `-diagnose`가 `trust_policy_incomplete`를 보고하면 저장소 항목을 확인한 뒤 `mkcert -install -repair-macos-trust`를 실행하세요.

```sh
mkcert -status
TRUST_STORES=system,nss mkcert -diagnose -json
```

### 프로젝트 진단

```sh
mkcert -diagnose -config mkcert.json
mkcert -diagnose -config mkcert.json -entry web -live -timeout 5s -json
```

활성 CA, 선택된 신뢰 저장소, 각 프로젝트 PEM 쌍의 재사용 가능 여부를 검사합니다 (`-live`는 v2–v5 설정의 엔드포인트도 프로브합니다. 진단이 완료되면 종료 코드 `0`을 반환하며, 발급 대기나 TLS 불일치 시 스크립트를 실패 처리하려면 `-check -config` 또는 `-verify-project`를 사용하세요).

## 단기 인증서 및 재사용

기본 리프 인증서 유효 기간은 2년 3개월입니다 (CA 만료일에 의해 상한이 제한됨). `-days N` (1–823)으로 재정의할 수 있습니다.

- **`-ensure`**: SAN, 키 유형, 용도, CA가 일치하고 유효 기간이 10% 초과 (또는 >30일) 남았으면 기존 PEM 쌍을 재사용하고, 그렇지 않으면 원자적으로 생성하거나 갱신합니다 (`.mkcert-ensure.lock`).
- **`-plan`**: CA를 초기화하거나 개인 키를 읽지 않고 `-ensure`의 동작 (`create`, `renew`, `reuse`, `failed`)을 읽기 전용으로 미리 봅니다.

```sh
mkcert -plan -json -ecdsa -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
mkcert -ensure -json -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

## 프로젝트 설정 (v1–v5)

인증서 항목을 `mkcert.json`에 정의합니다 (경로는 설정 파일 기준 상대 경로이며 기존 프로젝트 디렉터리 내부를 가리켜야 합니다):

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
mkcert -check -config mkcert.json -json   # 모두 재사용 가능하면 0, 발급/갱신 필요 시 3 반환
mkcert -config mkcert.json -json
mkcert -config mkcert.json -entry api-client -json
```

| 스키마 | 추가 항목 | 파일 |
| --- | --- | --- |
| v1 | 인증서 항목 (`id`, `names`, `ecdsa`, `client`, `days`) | [v1 schema](../../schema/mkcert-project-v1.schema.json) |
| v2 | `-verify-project`용 실시간 `endpoints` (`address`, `server_name`) | [v2 schema](../../schema/mkcert-project-v2.schema.json) |
| v3 | mTLS 엔드포인트 (`client_entry`, `health_path`) | [v3 schema](../../schema/mkcert-project-v3.schema.json) |
| v4 | Docker Compose 롤아웃 매핑 (`compose_file`, `compose_service`) | [v4 schema](../../schema/mkcert-project-v4.schema.json) |
| v5 | `-check-project-ready`용 Node 런타임 신뢰 프로브 | [v5 schema](../../schema/mkcert-project-v5.schema.json) |

VS Code 자동 완성을 사용하려면 `.vscode/settings.json`의 `json.schemas`를 해당 스키마 파일에 매핑하세요.

### 실시간 TLS 및 mTLS 엔드포인트 검증

- **단일 엔드포인트**:
  ```sh
  mkcert -verify-tls localhost:8443 -timeout 5s -config mkcert.json -entry web -json
  ```
- **프로젝트 엔드포인트 (v2+)**:
  ```sh
  mkcert -verify-project -config mkcert.json -timeout 5s -json
  ```
- **mTLS 및 비인증 요청 거부 확인 (v3+)**: `-mtls`를 추가해 `client_entry`를 제시하고 `health_path`에서 HTTP `2xx`를 검증하며, `-require-client-cert`로 클라이언트 인증서 없는 TLS 요청 거부를 확인합니다. `-wait`를 추가하면 `-timeout` 내에서 연결 거부나 만료 전 구 인증서 응답을 재시도합니다.
  ```sh
  mkcert -verify-project -config mkcert.json -entry web -mtls -require-client-cert -wait -timeout 20s -json
  ```
- **격리된 환경 (Docker / WSL / CI)**: 중첩/CA 번들을 내보낸 뒤 `-ca-bundle`과 `-sha256`으로 지문을 고정합니다 (`CAROOT`나 서버 개인 키가 필요하지 않습니다):
  ```sh
  mkcert -verify-project -config mkcert.json -ca-bundle dev-roots.pem -sha256 "$MKCERT_ACTIVE_CA_SHA256" -json
  ```

### Docker Compose 롤아웃 및 Node 준비 상태 점검

바인드 마운트된 인증서 디렉터리와 함께 v4 `project.json` (`compose_file` + `compose_service` + `endpoints`)에 서비스를 매핑합니다:

```sh
mkcert -deploy-project plan -config project.json
mkcert -deploy-project apply -config project.json -timeout 15s
mkcert -deploy-project recover -config project.json -timeout 15s -json
```

`apply`는 기존 인증서를 검증하고 변경된 서비스만 업데이트 및 재시작한 뒤 실시간 엔드포인트를 검증하며, 실패 시 자동으로 롤백합니다 (복구 상태는 기본 `CAROOT` 아래에 저장됩니다).

v5 Node 준비 상태 프로브 (`examples/compose-node-readiness`)는 다음 명령을 실행하세요:

```sh
mkcert -check-project-ready -config project.json -timeout 10s -json > readiness.json
```

## 로컬 CA 내보내기, 신뢰 등록 및 교체

- **공개 CA 내보내기** (`-overlap`을 사용하면 교체 중 현재 루트와 다음 루트를 모두 포함합니다):
  ```sh
  mkcert -export-ca -cert-file rootCA.pem
  mkcert -export-ca -overlap -cert-file dev-roots.pem -json
  ```
- **머신 간 공개 CA 신뢰 등록** (`rootCA-key.pem`은 발급 호스트에만 보관하세요):
  ```sh
  mkcert -plan -trust-ca rootCA.pem -sha256 "$fingerprint" -json
  mkcert -trust-ca rootCA.pem -sha256 "$fingerprint"
  mkcert -untrust-ca "$fingerprint"
  ```
- **무중단 로컬 CA 교체** (`CAROOT`는 기존 디렉터리에 유지하고, 비어 있는 `--next-caroot`를 지정하세요):
  ```sh
  mkcert -rotate-ca prepare -next-caroot "$next_caroot" -json
  mkcert -rotate-ca status -check-trust -json
  mkcert -rotate-ca activate
  mkcert -config mkcert.json # 리프 인증서 재발급 및 서버 리로드
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - `retire` 전에는 `mkcert -rotate-ca rollback`으로 발급을 되돌릴 수 있고, `mkcert -rotate-ca migrate`로 v1 교체 상태를 업그레이드할 수 있습니다.
  - `-deploy-project apply` 이후 Compose 엔드포인트와 Node 신뢰 프로브를 기준으로 폐기를 게이트하려면 `retire`에 `-require-project-ready` (필요 시 `-mtls` 포함)를 추가하세요.

## 관리형 프로젝트 (v3)

`mkcert managed`는 각 배포 세대를 명시적 상태 디렉터리 (`--state`, `--ca`, `--project`)에 저장하고 Compose 컨테이너의 `/run/mkcert` (`tls.crt`, `tls.key`, `ca.pem`)에 읽기 전용으로 마운트합니다. 새 CA는 기본적으로 v3 상태를 사용하며 [v6 설정](../../schema/mkcert-project-v6.schema.json)도 읽을 수 있습니다. [v7 설정](../../schema/mkcert-project-v7.schema.json)으로 여러 파일 디렉터리와 최대 한 개의 Compose 프로젝트에 같은 세대의 인증서를 배포할 수 있습니다.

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

각 파일 디렉터리에는 선택한 인증서와 v1 `deployment.json`을 게시합니다. 검사할 배포 대상은 `deployment_id`로, Compose 바인딩은 `target`으로 지정합니다. 기본 적용·재개·롤백은 프로젝트 단위입니다. 활성 파일 디렉터리를 제거하거나 옮기려면 먼저 등록을 해제하세요.

[v3 응답](../../schema/mkcert-managed-report-v3.schema.json)에서는 `action`이 `operation`으로 바뀝니다. 프로젝트가 하나여도 `authority.projects[ID]`에서 `revision`과 승인 대기 중인 `pending_plan`을 확인하세요. 승인 대기 중에도 다른 프로젝트를 배포할 수 있습니다. 파일 디렉터리와 Compose 프로젝트가 겹치면 실행을 막고, 대기 중인 배포가 있으면 CA 교체를 차단합니다. 계획은 CA 세대 번호와 해당 프로젝트의 리비전 및 활성 배포 세대를 기준으로 검증합니다.

### 파일 배포 시작하기 (v3.9)

새 프로젝트 디렉터리에서 실행하세요. 기존 CA를 쓰면 `init`을 생략하고, `PLAN_ID`는 `plan`이 반환한 ID로 바꾸세요. 아래 명령은 시스템 신뢰 저장소를 변경하지 않습니다.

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

- `scaffold`는 검증한 설정을 새 파일에만 씁니다. 기본 `file`은 인증서 ID가 `api`인 v6 프로젝트를 만듭니다. 이름을 생략하면 `localhost`를 씁니다. `multi`는 `local-tls`와 `worker-tls`를 쓰는 v7 프로젝트입니다. v6 `compose`는 `compose.yaml`의 `web` 서비스를 사용하고, v6 `mtls`는 클라이언트 인증서와 인증이 필요한 `/health` 검사를 추가합니다. 두 프리셋의 검사 주소는 `127.0.0.1:8443`입니다. 적용 전에 서비스와 이름, 포트를 환경에 맞게 조정하세요.
- `context show`와 `context clear`로 사용자 설정 디렉터리의 `mkcert-0disoft/context.json`에 저장한 기본값을 조회하거나 삭제합니다. 현재 디렉터리와 무관하게 `--state`를 지원하는 명령에 적용하며 명시한 플래그가 우선합니다. `--state`와 `--ca`를 모두 지정하거나 `--no-context`를 쓰면 기본값 전체를 무시합니다. 상태 경로나 CA를 바꾸거나 `--all`, CA 폐기 계획, 계획별 상태 조회를 쓰면 저장한 프로젝트를 적용하지 않습니다. `unregister`에는 프로젝트를 직접 지정해야 합니다. 기본값을 사용하면 실제 대상이 표준 오류에 표시됩니다.
- `resolve`는 신뢰할 수 있는 배포 디렉터리에서 선택된 세대의 인증서·키 쌍, 지문, 발급자 서명을 확인하고 키 내용 없이 절대 경로를 출력합니다. `deployment_id`가 빈 문자열이면 기존 인증서 사용을 중단하세요. `--watch`는 첫 배포 파일을 기다린 뒤 결과가 바뀔 때마다 JSON 한 줄을 출력합니다. 조회 간격(기본 1초, 최소 100ms)보다 짧은 단계는 놓칠 수 있으며 잘못된 인증서나 키를 발견하면 오류로 종료합니다. PATH에 `mkcert`를 등록하고 [Node.js](../../examples/resolve/load.mjs), [Go](../../examples/resolve/main.go), [Python](../../examples/resolve/load.py) 예제로 한 번씩 불러올 수 있습니다.

### 배포 정책과 감사 보고서 (v3.8)

[스키마 8](../../schema/mkcert-project-v8.schema.json)은 v3 상태에서 사용하는 v7 설정을 확장합니다. 정책을 사용하려면 `schema_version`을 8로 지정하고 아래 두 필드 중 하나 또는 둘 다 추가하세요. 이 예시는 `local`과 `gateway` 배포 대상 및 네 개의 `external_tls` 검사가 이미 정의된 경우입니다. 정책 프로젝트에는 v3.8 이상을 사용하세요. 기존 v6·v7 설정은 그대로 사용할 수 있습니다.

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

`PLAN_ID`는 계획 생성 결과의 ID로 바꾸세요. `rollout`에는 배포 대상이 두 개 이상 필요하며 각 대상을 정확히 한 번씩 배정해야 합니다. 단계와 대상은 선언 순으로 실행하며 설정된 로컬 검사를 모두 통과해야 합니다. `observe`는 양수인 Go 기간만큼 기다린 뒤 해당 단계를 다시 검사합니다. `require_previous_healthy`는 진행 전에 직전 단계를 재검사합니다. 파일 대상의 후보는 전체 배포 확정 전까지 `staged`에 표시됩니다. Compose 단계에서는 대상에 연결된 모든 서비스를 적용합니다.

`rollback_stage`는 실패한 단계에서 변경을 시도한 대상을 역순으로 복귀합니다. 원인을 해결한 뒤 `managed resume --state STATE --ca dev --plan PLAN_ID`를 실행하면 남은 복구를 마치고 같은 후보로 재시도합니다. `rollback_all`은 전체 계획을 복귀하므로 완료 후 새 계획을 생성하세요. 수동 `--deployment`로 순서를 바꿀 수 없습니다. v3.13부터 관리형 mTLS 교체 시 `rollout`을 유지하고 `rotation-plan`으로 순서를 확인할 수 있습니다.

`approval`을 선언하면 `renew --apply`와 `watch --apply`를 포함한 배포에 자동으로 승인 조건이 적용됩니다. 각 외부 검사는 필수 목록 또는 한 그룹에만 배정하세요. 그룹별로 서로 다른 검증자 키의 유효한 서명만 집계합니다. 예시에서는 `primary`와 `remote` 그룹 내 서로 다른 키 두 개가 필요합니다. 종료 코드 4는 외부 승인 대기 상태입니다. 아래의 챌린지 발급·검증·제출·재개 절차를 따르세요. 서명 대상인 프로젝트 해시에 두 정책이 포함되며 설정 또는 후보 세대가 바뀌면 기존 승인을 사용할 수 없습니다. CA 폐기 시에는 인증서별 실시간 검증도 필요합니다. 승인 정책이 없을 때 `--require-external-tls`는 기존대로 모든 외부 검사를 요구합니다.

`history`는 등록을 해제한 프로젝트를 포함한 보존 계획을, `inspect`는 지정한 계획을 조회합니다. `audit.plans`에서 이전·후보 인증서 지문과 단계별 결과, 승인 상태, 실행 시간을 확인하세요. 롤백한 후보는 현재 사용 중인 인증서와 다를 수 있습니다. 실행 시간은 v3.8로 실행한 작업부터 기록하며 기존 이력에서 확인할 수 없는 값은 생략합니다. 이력을 정리하면 계획과 함께 실행 기록도 삭제합니다.

### 주기적 관찰, 일괄 승인과 복구 미리보기 (v3.12)

[스키마 9](../../schema/mkcert-project-v9.schema.json)를 선택하고 `rollout.stages`에 다음처럼 단계를 정의하세요. 종료 시점에 한 번만 검사하려면 기존 v8의 `observe`를 사용하세요. 한 단계에 두 필드를 함께 지정할 수 없습니다.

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

최초 배포 검사는 별도로 실행합니다. 이 예시는 5초 후부터 총 12회 배포 파일 또는 Compose 상태와 설정된 로컬 검사를 확인합니다. 마지막 구간이 짧아도 종료 시점에 검사하고, 놓친 구간은 실패로 집계합니다. 연속 3회 실패하거나 남은 검사로 최소 성공 횟수에 도달할 수 없으면 기존 실패 정책을 실행합니다. 연속 실패 허용 횟수의 기본값은 0입니다. 검사 간격은 관찰 기간 이하의 양수로 지정하고 표본 수는 10,000개까지 허용합니다. 관찰 도중 프로세스가 중단되면 재개 시 해당 구간을 처음부터 다시 검사합니다. 결과는 `plan.stage_runs[].observation`에서 확인하세요.

```sh
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --outstanding --out-dir challenges
mkcert managed attest --challenge-dir challenges --key verifier.key --out-dir proofs
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof-dir proofs
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation resume --format table
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation rollback --format table
```

- 계획마다 전용 디렉터리를 사용하세요. 검증 호스트로 챌린지를 전달하고 서명한 JSON 파일만 돌려받으세요. 각 호스트에서 검증자 키별로 `attest`를 실행하면 다른 키의 챌린지는 건너뜁니다. 개인키는 검증 호스트에 보관하세요. 단일 파일 명령도 그대로 지원합니다.
- `--outstanding`은 충족한 검사를 제외하고 유효한 챌린지를 재사용합니다. 유효기간은 15분이며 만료 후 재발급할 때는 새 출력 디렉터리를 사용하세요. 내용이 다른 기존 파일은 덮어쓰지 않습니다. 제출 시 디렉터리 전체를 검증한 후 저장하며 동일한 증거는 중복 집계하지 않습니다. `batch.approvals`에서 남은 조건을 확인하고 준비가 되면 `managed resume --state STATE --ca dev --plan PLAN_ID`를 실행하세요.
- 복구 미리보기는 배포 계획의 저장 상태와 로컬 산출물을 읽습니다. 실제 서비스에 접속하거나 계획을 수정하지 않습니다. `diff.recovery`에서 산출물 상태, 차단 사유, 승인 무효화 여부와 단계별 복귀 범위를 확인하세요. 수동 배포에서 허용되는 경우 `--deployment ID`로 한 대상을 지정할 수 있습니다. 전체 롤백은 앞 단계까지 포함합니다. 실제 복구 시에는 실시간 검사가 적용됩니다.

### 실행 이력 조회 (v3.10)

```sh
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20 --cursor TOKEN
mkcert managed history --state ./state --ca dev --operation rollback --limit 10
```

- 기본값은 일치하는 전체 이력입니다. `--limit`을 1~1000으로 지정하고 다음 페이지에서는 같은 필터로 `TOKEN` 자리에 `audit.next_cursor` 값을 넣으세요. 커서가 없으면 마지막 페이지입니다. 조회 도중 다시 실행한 계획은 순서가 달라질 수 있습니다.
- 최근 실행 순으로 표시하고 미실행 계획은 생성 시각 순으로 뒤에 표시합니다. `--since`는 `30d`, `24h` 같은 양수 기간을 받으며 시각 정보가 없는 계획은 제외합니다. `--operation`은 계획 종류(`deploy`, `retire`) 또는 마지막 실행 명령(`apply`, `resume`, `rollback`)을, `--status`는 계획 단계 또는 마지막 실행 결과(`success`, `failed`, `awaiting_external`)를 조회합니다.
- 새 기록은 `plans/PLAN_ID.json.events/` 아래에 실행 ID별로 최대 1MiB의 JSONL 파일을 원자적으로 저장합니다. 기존 `.json.runs` 배열도 함께 읽습니다. 구버전에서는 새 실행 기록이 보이지 않습니다. `history-index/`는 필요할 때 다시 만드는 조회용 캐시입니다. 업그레이드 후 첫 조회는 보존된 모든 계획을 읽을 수 있습니다.
- `deployment_status`와 `audit_status`를 따로 확인하세요. `audit_write_failed`로 종료해도 배포 상태가 `complete`이면 배포가 반영된 상태입니다. 재실행 전에 `managed status --plan PLAN_ID`로 확인하고 기록 저장 문제를 별도로 해결하세요. 외부 승인 대기 종료 코드는 기존과 같은 4입니다.

### 대상별 단계적 배포 (v3.2)

배포 대상이 두 개 이상인 v7 프로젝트에서 일반 배포 계획을 생성하세요. 아래 예시는 파일 대상에 먼저 적용했다가 되돌린 뒤, 같은 후보 세대로 파일과 Compose에 차례로 배포합니다.

```sh
mkcert managed apply --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed status --state STATE --ca dev --plan PLAN_ID
mkcert managed rollback --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment gateway
```

`plan.rollout`에서 대상 ID별 진행 상태를 확인하세요. 단계가 성공해도 `staged`라면 프로젝트는 아직 예약 상태이며 파일 소비자는 이미 후보 세대를 사용합니다. 대상 ID 없이 `resume`을 실행하면 남은 대상을 모두 처리합니다. 마지막 단계에서 프로젝트 전체를 재검사한 후 확정하거나 외부 승인을 기다립니다. 승인 대기 중 특정 대상을 되돌리면 기존 증거가 무효화됩니다. 대상 롤백 도중 중단되면 같은 롤백 명령으로 복구를 마치세요.

확정 후에는 프로젝트 전체를 롤백할 수 있습니다. mTLS 신뢰 중첩에는 프로젝트 전체 적용 또는 선언한 배포 정책을 사용하세요. Compose 대상 변경은 프로젝트 전체 적용이 필요합니다. 단계적 배포 기록을 만든 뒤에는 상태를 변경하는 모든 호스트에 v3.2 이상을 사용하세요.

### 관리형 v2 CA 이전

기존 쓰기 작업을 중지하고 상태를 백업한 뒤 대기 중인 계획과 CA 교체를 완료하세요. CA별로 아직 존재하지 않는 별도 경로를 지정하고, 양쪽 개인 키를 모두 보호하세요.

```sh
mkcert managed upgrade --state OLD --ca dev --check
mkcert managed upgrade --state OLD --ca dev --out NEW
mkcert managed upgrade --state NEW --ca dev --verify
```

기존 마운트와 이전 기록을 위해 OLD를 원래 위치에 보관하세요. 이전하면 OLD가 동결되고 CA와 배포 이력이 유지됩니다. 중단된 이전은 동일한 `--out`으로 재시도하세요. 미실행 계획은 다시 생성하세요. 이전한 CA를 변경하거나 배포를 시작하기 전에는 `mkcert managed upgrade --state NEW --ca dev --revert`로 복귀할 수 있습니다. 변경을 확정한 후에는 NEW를 계속 사용하세요. 기존 v2 상태는 이전 전까지 레거시 모드로 동작합니다. 레거시 상태가 필요한 경우에만 `init --compat-v2`를 사용하세요.

### 등록 전 검증하기

```sh
mkcert managed validate --config project-v6.json
mkcert managed validate --config project-v6.json --ca dev --compose
```

CA나 상태 디렉터리를 만들기 전에 실행하는 읽기 전용 검사입니다. 기본값은 매니페스트의 `ca_id`이며, `--ca`를 지정하면 이 값과 일치해야 합니다. `--compose`를 추가하면 실제 Compose 설정을 읽어 참조한 서비스가 존재하는지 확인합니다. 결과 JSON은 `validation.compose_status`를 포함합니다. 검증 실패 시 0이 아닌 코드로 종료하며 `reason_code`, `validation.field`, 식별 가능한 경우 `validation.resource_id`를 반환합니다. 실제 TLS 연결과 앱 준비 상태는 배포 과정에서 검사합니다.

### Compose 데모 실행하기

`8443`과 `8080` 포트가 비어 있는 상태에서 [examples/compose-node-readiness](../../examples/compose-node-readiness)를 복사하세요 (nginx 경로를 `/run/mkcert/tls.crt` 및 `/run/mkcert/tls.key`로 설정하고, Homebrew/Scoop 설치 시 `mkcert` 대신 `mkcert-0disoft`를 사용하세요):

```bash
state="$HOME/.local/share/mkcert-managed-demo"
mk() { mkcert managed "$1" --state "$state" --ca dev "${@:2}"; }

mk init
mkdir -p certs
mk export-ca --out certs/rootCA.pem
docker compose up -d --no-deps frontend
mk register --config project-v6.json
mk plan
# PLAN_ID를 출력된 plan_id로 바꾸세요:
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- `mk status --plan PLAN_ID`로 상태를 확인하고, `mk resume --plan PLAN_ID`로 중단된 실행을 이어가며, `mk rollback --plan PLAN_ID`로 이전 세대를 복원합니다.
- **증분 Compose 롤아웃**: 변경되지 않은 인증서는 `certificate_artifacts`를 통해 재사용됩니다. `managed apply`는 인증서 서명이 필요할 때만 CA 개인키를 읽으며, 배포를 확정하기 전에 설정된 검사를 실제 서비스에 대해 수행합니다. `--parallel N` (기본값 `2`, 최대 `4`)으로 동시성을 제어하며, `--group GROUP_ID`로 실패한 단일 종속성 그룹만 `rollback`한 뒤 `resume`할 수 있습니다.
- **공유 CA**: 서로 다른 `--project ID` 값을 지정해 여러 매니페스트를 하나의 `--ca`에 등록할 수 있습니다 (`authority.projects`가 각 프로젝트를 추적합니다).

### 로컬 앱에 파일로 배포하기

같은 호스트에서 직접 실행하는 앱은 프로젝트 매니페스트에 전용 디렉터리를 `"file_target": "local-tls"`처럼 지정할 수 있습니다. 매니페스트 기준 상대 경로를 사용하며, 첫 배포 때 대상 디렉터리가 비어 있어야 합니다. 이 경로는 버전 관리에서 제외하고 앱에 읽기 권한을 부여합니다.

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

기존 `register`, `plan`, `apply` 명령을 사용합니다. 앱은 `local-tls/deployment.json`을 한 번 읽고 같은 세대에서 인증서와 키 경로를 가져옵니다. `staged`나 `reverting` 단계에서는 `staged` 값을, `active` 단계에서는 `active` 값을 사용합니다. 선택한 값이 `null`이면 읽을 관리형 PEM 쌍이 없습니다. `deployment_id`가 바뀌면 다시 읽고, `certificates.<인증서 ID>.cert_file`, `key_file`, `ca_file`은 `local-tls` 기준으로 해석합니다. `ca_file`에는 발급 CA의 공개 인증서가 들어 있습니다.

`{"id":"app-ready","kind":"host","certificate":"api","port":8080,"path":"/ready"}`를 검사 목록에 추가하면 mkcert가 `http://127.0.0.1:8080/ready`를 조회합니다. 앱은 직접 HTTPS 요청을 한 뒤 HTTP 200과 `{"status":"ready","peer_leaf_sha256":"<실제로 관측한 SHA-256 지문>"}`을 반환하면 됩니다. 같은 인증서에 대한 `tls` 검사도 구성해야 합니다.

`resume`은 스테이징된 배포 ID를 그대로 사용합니다. `rollback`은 직전 검증 세대로 돌아가며, 첫 배포를 되돌리면 `inactive`가 됩니다. 파일 소비자를 종료하고 등록을 해제하면 매니페스트가 비활성화됩니다. 이미 내보낸 세대별 파일은 대상 디렉터리에 보존됩니다.

### 인증서 갱신 확인 및 적용

```sh
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --check
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --apply
```

`--check`는 CA 공개 인증서로 판단하며 인증서마다 조치, 사유, 현재 만료일, 갱신 시작 시점을 `renewal.certificates`에 반환합니다. 종료 코드 `0`은 전부 재사용 가능, `3`은 발급 또는 갱신 필요, `1`은 작업 충돌 또는 오류를 뜻합니다. CA에 등록된 프로젝트가 하나면 `--project`를 생략할 수 있습니다.

스케줄러나 CI에서 `--apply`를 실행하면 한 번만 갱신을 시도합니다. 모두 재사용할 수 있으면 새 계획, 산출물, Compose 호출이 생기지 않습니다. 발급이 필요하면 기존 관리형 배포 절차를 실행합니다. 진행 중인 계획은 출력된 `plan_id`로 `resume` 또는 `rollback`할 수 있습니다. CA 교체 중에는 `renewal.rotation_ca_sha256`이 반환됩니다. 구성만 바꾸거나 CA 교체로 인한 배포가 필요하면 기존 `plan`과 `apply` 절차를 사용합니다.

공유 CA에 등록된 모든 프로젝트를 확인하거나 갱신하려면 `--all`을 사용합니다.

```sh
mkcert managed renew --state STATE --ca dev --all --check --parallel 2
mkcert managed renew --state STATE --ca dev --all --apply
```

`renewal.projects`에 프로젝트 ID 순으로 인증서별 판단과 생성된 계획 ID가 표시됩니다. 읽기 전용 확인은 최대 `--parallel`개 프로젝트를 동시에 검사합니다. 확인 도중 오류가 있으면 종료 코드 `1`을 반환합니다. 적용은 프로젝트를 순차 처리하다가 첫 실패나 승인 대기에서 멈춥니다. 완료한 프로젝트는 유지되며 후속 항목은 `not_run`으로 표시됩니다. `resume` 또는 `rollback`으로 대기 중인 계획을 처리한 뒤 일괄 실행을 반복하면 현재 상태를 다시 확인합니다.

갱신 적용에 `--require-external-tls`를 추가하면 실행 중 생성되는 각 배포에 외부 승인이 필요합니다. 이 모드에서 갱신이 필요한 프로젝트에는 `external_tls` 검사가 있어야 합니다. 승인 대기 시 종료 코드 `4`와 계획 ID를 반환합니다.

### 갱신 시점과 배포 상태 감시 (v3.7)

```sh
mkcert managed watch --state STATE --ca dev --all --live --once
mkcert managed watch --state STATE --ca dev --project app --events jsonl
mkcert managed watch --state STATE --ca dev --all --parallel 2 --apply
```

`watch`는 v3 상태에서 포그라운드로 실행됩니다. 첫 번째 명령으로 한 번 점검해 보세요. 최초 발급을 포함한 인증서 발급과 배포는 `--apply`를 지정할 때만 실행합니다. `--all`은 이후 등록되는 프로젝트도 포함합니다. 범위를 제한하려면 `--project ID`를 지정하세요. 프로젝트가 하나면 두 옵션 모두 생략할 수 있습니다. Ctrl+C로 종료하고 재부팅 후 명령을 다시 시작하면 즉시 재평가합니다.

- 프로젝트별로 독립 실행하며 동시 작업 수는 `--parallel`로 지정합니다(기본 2, 범위 1~4). 가장 이른 갱신 시각과 다음 점검 시각 중 먼저 도래하는 시점에 확인합니다. `--interval` 기본값은 5분, 최솟값은 1초입니다. 실패 시 1초부터 대기 시간을 두 배씩 늘리며 5분과 점검 간격 중 짧은 쪽을 상한으로 삼습니다. CA 교체 중에는 갱신을 보류합니다.
- `--live`는 활성 파일 세대, Compose 설정과 컨테이너 준비 상태, 설정된 로컬 TLS·mTLS 서버의 인증서 지문도 확인합니다. 불일치만으로 재배포하지 않습니다. 대기 중인 배포는 활성 세대 검사를 건너뛰며 중단된 계획은 별도로 복구해야 합니다.
- 새 배포에 외부 승인 증거를 요구하려면 `--apply`와 `--require-external-tls`를 함께 사용하세요. 대기 계획은 자동 승인하거나 재개하지 않습니다. 마지막 계획 파일 갱신 이후 `--approval-timeout`(기본 24시간)이 지나도 미해결 상태면 `approval.overdue`를 출력합니다. `managed doctor`로 확인하고 기존 외부 승인 및 재개 절차를 진행하세요.
- 표준 출력은 [JSON Lines 이벤트 스키마](../../schema/mkcert-managed-watch-v1.schema.json)를 따릅니다. 같은 프로세스에서 관찰한 상태가 유지되면 중복 출력을 억제합니다. CI에서는 `--once`로 한 번 실행하세요. 종료 코드는 실패·불일치(1), 재개 준비를 포함한 승인 대기(4), 발급 필요·만료 임박(3), 정상(0) 순으로 우선합니다.

### 감시 상태 저장과 사용자 서비스 (v3.11)

```sh
mkcert managed watch --state STATE --ca dev --all --persist --once
mkcert managed events --state STATE --ca dev --project app --since 24h
mkcert managed events --state STATE --ca dev --cursor 42 --follow
```

- `--persist`는 출력 전에 CA 디렉터리의 `watch.json`에 프로젝트별 체크포인트와 이벤트 이력을 함께 저장합니다. 각 이벤트에는 고유한 `event_id`와 CA별로 증가하는 `sequence`가 붙습니다. 재시작하면 실제 인증서와 상태를 즉시 다시 확인합니다. 체크포인트가 일치하면 중복 억제 상태와 재시도에 쓰는 실패 횟수를 복원합니다. 변화가 없으면 `--once`가 출력 없이 기존 종료 코드만 반환할 수 있습니다.
- 소비자마다 마지막으로 처리한 순번을 저장하고 예시의 42 대신 `--cursor`로 전달하세요. 해당 순번 다음부터 재생하며 `--follow`는 1초마다 확인합니다. 보존 기간은 7일이며 최대 4,096건, 체크포인트 포함 8MiB입니다. 저장할 때 오래된 기록부터 정리합니다. 커서가 만료되면 오류가 발생합니다. 커서를 생략하면 남은 이력을 재생합니다. 프로젝트 필터를 지정하면 CA 전체 이벤트는 제외합니다.
- 주기 검사는 예정 시각보다 최대 5%(상한 30초) 앞당겨 분산합니다. 전체 등록 목록은 5분과 설정한 검사 간격 중 짧은 주기로 동기화합니다. 배포 직전에는 최신 리비전과 리소스 충돌을 다시 확인합니다. CA마다 지속 감시 또는 저장형 감시를 한 번에 하나만 실행할 수 있습니다.

```sh
mkcert managed service install --state STATE --ca dev --all --dry-run
mkcert managed service install --state STATE --ca dev --all
mkcert managed service status --state STATE --ca dev
mkcert managed service uninstall --state STATE --ca dev
```

바이너리를 계속 사용할 경로에 둔 후 설치하세요. 사용자 서비스는 Windows 작업 스케줄러, macOS LaunchAgent, Linux systemd 사용자 관리자를 통해 설치 직후와 로그인 시 실행됩니다. 절대 경로를 고정하고 실행 시 저장된 컨텍스트를 무시하며 이벤트를 항상 저장합니다. 하나만 감시하려면 `--all` 대신 `--project ID`를 사용하세요. 포그라운드 감시를 먼저 종료하고 `--dry-run`으로 설정을 확인하세요. **설치할 때 `--apply`를 추가해야 자동 발급과 배포가 활성화됩니다.** 설정이나 바이너리 경로를 바꿀 때는 제거 후 다시 설치하세요. 제거해도 CA, 인증서, 이벤트 이력은 남습니다.

### 독립 프로젝트 병렬 갱신 (v3.1)

v3 상태에서 `--all --independent`를 지정하면 개별 프로젝트가 실패하거나 승인 대기 중이어도 나머지 갱신을 계속합니다. 프로젝트별로 적용을 확정하며 `--parallel`은 동시에 처리할 프로젝트 수를 제한합니다(기본 2, 범위 1~4). CA 교체 중에는 갱신할 수 없습니다.

```sh
mkcert managed renew --state STATE --ca dev --all --independent --apply --parallel 2 --require-external-tls
mkcert managed renew --state STATE --ca dev --all --independent --check
mkcert managed renew --state STATE --ca dev --all --independent --resume-ready
```

`renewal.projects[]`에서 각 프로젝트의 `project_id`, `plan_id`, `approval.outstanding_checks`를 확인하고, 남은 검사마다 아래의 challenge, attest, submit 단계를 수행하세요. 적용을 반복해도 대기 계획은 유지됩니다. `--check`는 배포를 확정하지 않고 `approval.ready`로 재개 가능 여부를 표시합니다.

`--resume-ready`는 **개별 실행으로 시작한 계획을 포함해** 해당 CA에서 이미 외부 승인 대기 중인 모든 배포를 대상으로 합니다. 새 계획을 만들지 않으며 저장된 계획의 설정으로 서명 증거와 로컬 검사를 다시 확인합니다. 한 건만 처리할 때는 `resume --plan ID`를 사용하세요. 승인 대기 이외의 중단된 배포는 개별 재개하거나 롤백하세요.

`summary`에서 `ready_to_resume`은 `awaiting_external`에 포함됩니다. 종료 코드는 실패(1), 승인 대기(4), 확인 시 발급 필요(3), 성공(0) 순으로 우선합니다. 일부 실패해도 다른 프로젝트의 완료된 배포는 유지됩니다.

### 프로젝트 등록 해제와 배포 산출물 정리

등록을 해제하기 전에 프로젝트의 Compose 컨테이너를 제거하거나 인증서 파일을 사용하는 앱을 종료합니다. 파일로만 배포한 프로젝트나 Docker 엔진 기록이 없는 기존 Compose 배포는 소비자 종료를 확인한 후 `--confirm-inactive`를 사용합니다. 실행 중이거나 중지된 Compose 컨테이너, 검사한 엔진의 바인드 마운트, 진행 중인 계획이나 CA 교체가 등록 해제를 막을 수 있습니다.

```sh
mkcert managed unregister --state STATE --ca dev --project PROJECT_ID
mkcert managed prune --state STATE --ca dev
mkcert managed prune --state STATE --ca dev --apply
```

`prune`은 산출물별 정리 여부와 사유를 미리 보여줍니다. `--apply`는 Docker 마운트를 다시 확인한 뒤 정리 가능한 Compose 산출물을 제거합니다. 활성 배포, 재사용 중인 PEM 경로, 재개와 롤백에 필요한 파일은 보존합니다. 파일로만 배포했거나 현재 Docker 엔진과 일치하는 기록이 없는 산출물도 보존합니다. 수동 컨테이너 작업은 정리 전에 마치고, 관리형 Compose 파일은 기록된 Docker 엔진에서 사용하세요. 과거 계획은 `status --plan`으로 조회할 수 있습니다.

### 배포 미리보기와 관리형 프로젝트 진단 (v3.6)

```sh
mkcert managed diff --state STATE --ca dev --project app --format table
mkcert managed doctor --state STATE --ca dev --all --format summary
mkcert managed status --state STATE --ca dev --project app --deployment local --format json
```

v3 상태에서 `diff`, `doctor`, `status`는 `--format json|table|summary`를 지원합니다. 기본값은 JSON입니다. 자동화에는 [v3 보고서 스키마](../../schema/mkcert-managed-report-v3.schema.json)를 참고하세요. 점검 중에는 인증서를 발급하거나 계획을 저장하거나 서비스를 시작하지 않습니다. CA 잠금을 사용하므로 점검이 길어지면 쓰기 작업이 대기할 수 있습니다.

- `diff`는 등록된 설정으로 전체 배포를 실행할 때의 영향을 예측합니다. 프로젝트가 하나면 ID를 생략할 수 있습니다. 외부 승인 조건을 확인하려면 `--require-external-tls`를 추가하세요. `--deployment ID`는 배포 대상 행과 집계만 필터링하며 인증서 판단과 승인 범위는 프로젝트 전체에 적용됩니다. 파일 배포는 인증서를 모두 재사용해도 새 세대를 게시합니다. Compose의 `converge`는 실행 대상 서비스이며 실제 컨테이너 교체 여부는 Docker가 결정합니다. `detach`는 기존 서비스를 중지하지 않습니다. Compose 정보를 읽지 못하면 종료 코드가 0이어도 `diff.unknown`을 확인하세요.
- `doctor`는 공개 CA, 기록된 신뢰 저장소, 등록 설정, 인증서 발급 판단, 저장된 산출물, 게시된 파일, Compose 설정과 컨테이너 준비 상태, 대기 계획과 외부 승인 증거를 점검합니다. `--all` 또는 `--project ID`로 범위를 선택합니다. 대기 중인 배포는 복구 및 승인 상태를 별도로 표시합니다. 각 문제의 `next_command`는 검토할 명령과 인자 배열입니다. 문제가 없으면 종료 코드 0, 조치가 필요하면 1과 `action_required`를 반환합니다. 실제 TLS 엔드포인트 접속과 CA 서명 키 사용 가능 여부는 검사하지 않습니다.
- `status`는 `--project ID`와 `--deployment ID`로 활성 배포를 필터링합니다. 저장된 계획은 `--plan ID`로 별도 조회하세요. v6 설정의 기본 배포 대상 ID는 `default`입니다.

### 관리형 상태와 이력 정리 (v3.5)

독립 갱신은 프로젝트 잠금을 획득한 뒤 해당 프로젝트의 스냅샷을 읽습니다. 저장할 때 최신 인덱스를 다시 확인하고 변경된 스냅샷만 쓴 뒤 인덱스를 원자적으로 교체합니다. 기존 v3 상태를 그대로 사용하며 전체 보고서에는 모든 프로젝트가 표시됩니다.

```sh
mkcert managed prune --state STATE --ca dev --history
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d --apply
```

이력 옵션을 하나라도 지정하면 v3 스냅샷과 저장된 계획만 정리합니다. 먼저 `prune.history`에서 대상 ID, 크기, 사유를 확인하세요. 정리 대상이 있으면 `prune.reclaimable_bytes`에 예상 파일 크기 합계가 표시됩니다. `--apply`로 삭제한 계획은 `status --plan`으로 조회할 수 없습니다. 배포 산출물은 이력 옵션 없이 `prune`으로 별도 정리합니다.

`--history`만 지정하면 보호되지 않은 모든 이력이 대상입니다. `--keep-generations N`은 프로젝트별로 스냅샷과 계획을 구분해 보호 항목을 포함한 최신 파일 N개씩을 보존합니다. 여러 프로젝트에 걸친 계획은 별도로 집계합니다. `--older-than`은 파일 수정 시각 기준이며 정수 일수(하루 24시간) 또는 `12h` 같은 Go 기간 표기를 받습니다. 두 조건을 함께 쓰면 모두 충족해야 삭제합니다. 현재 스냅샷, 대기 중이거나 유효한 계획, 연속 롤백과 Compose 마운트 확인에 필요한 계획은 보존합니다. 정리 중에는 CA를 단독으로 잠급니다.

### 레거시 프로젝트 마이그레이션

기존 쓰기 작업을 중지하고 이전 상태를 백업한 뒤 관리형 상태 디렉터리로 가져오세요:

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### 배포를 확정하기 전에 외부 TLS 검증

등록된 프로젝트에 Ed25519 `verifier_key`를 포함한 `external_tls` 검사를 추가하고, `plan --require-external-tls`로 배포를 계획합니다. 첫 `apply`는 후보 인증서로 서비스를 전환하고 로컬 검사를 수행한 뒤 `awaiting_external` 상태와 종료 코드 `4`를 반환합니다.

```sh
mkcert managed plan --state STATE --ca dev --project app --require-external-tls
mkcert managed apply --state STATE --ca dev --plan PLAN_ID
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --project app --check ci-tls --out challenge.json

# 외부 검증 호스트에서 실행
mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json

# CA를 관리하는 호스트에서 실행
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof proof.json
mkcert managed resume --state STATE --ca dev --plan PLAN_ID
```

외부 검사마다 유효한 증거를 제출합니다. 챌린지는 15분 동안 유효하며 배포 계획, 스테이징된 세대, 리프 인증서 지문에 연결됩니다. `resume`은 증거와 로컬 배포 상태를 다시 확인한 뒤 활성 세대를 확정합니다. 대기 중에는 `managed rollback --plan PLAN_ID`로 이전 세대를 복원할 수 있습니다. v3 계획에는 관리 호스트와 검증 호스트 모두 v3를 사용하세요. 서명에는 CA 세대 번호, 프로젝트 리비전과 배포 대상 ID도 포함됩니다.

### 중단 후 재개할 수 있는 CA 교체 (v3.13)

```sh
mkcert managed rotation-plan --state STATE --ca dev --format table
mkcert managed rotate --state STATE --ca dev --apply
mkcert managed rotate --state STATE --ca dev --resume
mkcert managed rotate --state STATE --ca dev --resume --confirm-retire ROTATION_ID
```

1. v3 상태에서 `rotation-plan`으로 인증서별 검증 범위, 의존 관계, 미완료 계획과 신뢰 저장소를 확인하세요. 차단 사유가 있으면 종료 코드 1을 반환합니다. 향후 서비스 연결과 외부 승인처럼 아직 판단할 수 없는 항목은 `rotation_plan.unconfirmed`에 표시합니다.
2. `--apply`로 한 번 시작하세요. CA 디렉터리의 `rotation-run.json`에 교체 ID와 프로젝트별 계획 ID를 기록합니다. 다음 CA를 준비하고 신뢰를 확인한 뒤 활성화하여 프로젝트를 순서대로 이전합니다. `trust`에서 멈추면 기록된 저장소에서 새 공개 루트를 확인하세요. 필요한 저장소를 지정해 `managed trust --generation next`를 실행하거나 아래 절차에 따라 두 공개 루트가 포함된 번들을 배포하세요. OS 신뢰 저장소에 자동으로 등록하지 않습니다.
3. 중단되면 원인을 해결하고 `--resume`으로 재개하세요. 종료 코드 4는 응답의 `plan_id`에 대한 외부 증거가 필요하다는 뜻입니다. 위의 챌린지 발급·검증·제출 후 재개하세요. 교체 중에는 프로젝트 등록 목록을 유지하세요. `rotation.recovery`에서 복구 범위를 확인하고 배포 계획은 `managed diff --plan PLAN_ID --operation rollback`으로 복귀 작업을 미리 볼 수 있습니다. 정책에 따라 전체 롤백된 경우 다음 교체 재개 시 새 계획을 생성합니다.
4. **`awaiting_confirmation`에서 모든 소비자의 이전을 확인하세요.** `ROTATION_ID`에 `rotation.rotation_id`를 넣어 폐기를 승인합니다. 승인 후 재시도할 때도 이 확인은 유지됩니다. 관리형 mTLS 번들을 새 루트만 포함하도록 재배포하고 기존 폐기 검증을 통과한 뒤 mkcert가 소유한 이전 신뢰 항목을 제거합니다. 폐기 계획에는 새 외부 증거가 필요할 수 있습니다. `rotation.phase`가 `complete`인지 확인하세요.

배포 정책이 있으면 먼저 Compose에 이전 인증서를 유지한 채 두 루트를 배포합니다. TLS 및 클라이언트 검사가 통과하면 정책 순서에 따라 새 인증서를 적용합니다. 같은 mTLS 인증서를 내보내는 파일 대상은 Compose 대상보다 뒤에 배치하세요. 관련 없는 파일의 단계 순서는 유지됩니다. 중첩 신뢰로 교체 중 인증서 호환성을 유지하지만 컨테이너 재시작으로 연결이 끊길 수 있습니다. 작업 중 상태를 쓰는 모든 호스트에는 v3.13 이상을 사용하세요. 아래 개별 CA 명령을 이용한 수동 교체도 지원합니다.

### 관리형 CA 교체 및 외부 TLS 증명

```bash
mk prepare-ca
mk trust --generation next --stores system
mk export-ca --overlap --out dev-roots.pem
# 중첩 번들로 컨슈머를 리로드한 뒤 실행:
mk activate-ca
mk plan
mk apply --plan DEPLOY_PLAN_ID
mk plan --operation retire --parallel 2
mk apply --plan RETIRE_PLAN_ID
```

v3.2에서는 `activate-ca` 후 위 예시의 프로젝트별 배포 단계를 다음 일괄 명령으로 대체할 수 있습니다. 기존 CA 폐기 계획을 만들기 전에 실행하세요.

```bash
mk renew --all --independent --rotation --check
mk renew --all --independent --rotation --apply --parallel 2
```

발급이 필요하면 확인 명령은 종료 코드 3을 반환합니다. 적용을 반복해도 새 CA로 이전한 프로젝트는 기존 산출물만 확인하고 다시 배포하지 않습니다. 각 배포에 외부 승인을 요구하려면 적용 명령에 `--require-external-tls`를 추가하세요. 증거 제출 후 `mk renew --all --independent --rotation --resume-ready`로 재개할 수 있습니다. 기존 CA 폐기는 별도 계획과 증거로 진행합니다.

공유 CA를 폐기할 때는 최대 `--parallel`개 프로젝트를 동시에 확인합니다. 허용 범위는 1~4이며 기본값은 2입니다. `project_checks`에는 프로젝트 ID 순으로 결과가 표시됩니다. 실제 서비스 검사 후 구성과 증거를 다시 확인하고 신뢰 항목을 순차 제거합니다.

폐기 전 외부 CI 러너나 원격 호스트의 서명된 TLS 검증을 필수로 요구하려면:

1. 검증자에서 Ed25519 키를 생성 (`mkcert managed verifier-keygen --out verifier.key`)하고 `project.json`의 `external_tls` 검사 아래에 공개 `verifier_key`를 추가합니다.
2. 15분 유효 챌린지를 내보냅니다: `mk challenge --plan RETIRE_PLAN_ID --project PROJECT_ID --check ci-tls --out challenge.json`.
3. 검증자에서 증명합니다: `mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json`.
4. 제출 후 폐기합니다: `mk submit --plan RETIRE_PLAN_ID --proof proof.json && mk apply --plan RETIRE_PLAN_ID`.

### 관리형 Compose에서 mTLS 사용

클라이언트 인증서에 `client: true`를 설정하고 양쪽 서비스에 `/run/mkcert/ca.pem`을 마운트한 뒤, `target`, `client_certificate`, `client_target`, `health_path`, `client_probe` (`{ "port": 3000, "path": "/certificates/ready" }`)를 포함한 `tls` 검사를 구성하세요. CA 교체 중 mkcert는 리프 쌍을 전환하기 전에 자동으로 중첩 신뢰 단계를 거칩니다.

## 추가 옵션 및 사용 팁

플래그는 호스트명 앞에 배치하세요 (예: `mkcert -key-file key.pem -cert-file cert.pem example.com '*.example.com'`):

- `-cert-file FILE`, `-key-file FILE`, `-p12-file FILE`: 사용자 지정 출력 경로.
- `-ecdsa`: P-256 키 사용, `-client`: 클라이언트 인증용 인증서, `-pkcs12`: `.p12` 생성 (암호 `changeit`).
- `-csr CSR`: 기존 CSR 서명 (최대 1 MiB, 암호 없는 DNS/IP/이메일/URI SAN 지원).
- **S/MIME**: 이메일 주소 (`mkcert name@example.com`)를 전달하면 S/MIME 인증서를 생성합니다.
- **Node.js**: 지원되는 Node 버전에서는 `--use-system-ca`를 사용하거나 `export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"`을 설정하세요.
- **모바일 기기**: `mkcert -export-ca -cert-file rootCA.pem`으로 `rootCA.pem`을 내보냅니다. iOS/iPadOS 설정에서 설치 후 전체 신뢰를 활성화하거나 ([프로파일 가이드](https://support.apple.com/en-us/102400), [신뢰 가이드](https://support.apple.com/en-ca/102390)), Android에서 디버그 신뢰 앵커를 구성하세요 ([네트워크 보안 구성](https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa)).
- **`CAROOT`**: `mkcert -CAROOT`로 활성 CA 폴더를 출력하고, `CAROOT` 환경 변수로 재정의할 수 있습니다.

## 개발 및 릴리스

저장소 루트에서 `go build .`으로 빌드합니다. [main.go](../../main.go)는 버전과 표준 입출력을 [internal/app](../../internal/app)에 전달합니다. 명령 실행, 상태 저장, 배포 절차는 이 패키지에서 관리합니다.

| 패키지 | 역할 |
| --- | --- |
| [certificate](../../internal/certificate) | 인증서 발급 정책, 지문 계산, 재사용 판단 |
| [fileio](../../internal/fileio) | 출력 경로 검사, 잠금, 임시 파일을 통한 쓰기, 운영체제별 권한 설정 |
| [managed](../../internal/managed) | 프로젝트와 CA 상태 모델, Compose 의존성 그룹, 병렬 작업 |
| [truststore](../../internal/truststore) | 운영체제, NSS, Java 신뢰 저장소 관리 |
| [verification](../../internal/verification) | TLS·mTLS 연결, 인증서 지문, HTTP 상태 검사 |

단위 테스트는 각 구현 파일과 같은 패키지에 있습니다. 루트에서 아래 명령으로 전체 패키지와 [릴리스 검증 코드](../../tests)를 함께 검사합니다.

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# Linux / macOS:
go test -race -mod=readonly ./...
```

- 릴리스 아티팩트는 Go 1.27.5를 사용해 `bash scripts/build-release.sh <tag> /tmp/mkcert-release`로 빌드합니다 ([release.yml](../../.github/workflows/release.yml)).
- Linux 릴리스 검증은 빌드한 바이너리로 Compose 데모를 배포합니다. 두 번째 배포에서 프런트엔드를 중지해 검증 실패를 유도한 뒤, 프런트엔드를 복구하고 `resume`이 준비된 인증서를 그대로 검증하는지 확인합니다.
- 버전 태그를 푸시하면 Linux, macOS, Windows에서 **Prepare release**가 실행되어 GitHub 드래프트 릴리스가 생성되며, 이를 게시하면 [packages.yml](../../.github/workflows/packages.yml)이 실행되어 체크섬을 검증하고 Homebrew 포뮬러와 Scoop 매니페스트를 업데이트합니다.
