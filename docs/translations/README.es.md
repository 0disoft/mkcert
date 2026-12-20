# mkcert

[English](../../README.md) | [한국어](README.ko.md) | **Español** | [中文](README.zh.md) | [Français](README.fr.md) | [हिन्दी](README.hi.md)

Una herramienta sencilla para crear certificados de desarrollo de confianza local sin configuración previa.

Este es el [fork de 0disoft](https://github.com/0disoft/mkcert) de [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert) ([comparación de commits](https://github.com/0disoft/mkcert/compare/FiloSottile%3Amkcert%3Amaster...master)).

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

`mkcert -install` crea una CA local y la registra en los almacenes de confianza del sistema y del navegador. `mkcert NAME...` emite certificados finales firmados por esa CA sin comandos manuales de OpenSSL.

> [!WARNING]
> Nunca compartas `rootCA-key.pem`: cualquiera que lo posea puede interceptar el tráfico TLS en el que confía tu equipo.

## Instalación

### macOS (Homebrew)

Instala `mkcert-0disoft` junto con el `mkcert` original con verificación SHA-256:

```sh
brew tap 0disoft/mkcert https://github.com/0disoft/mkcert.git
brew install 0disoft/mkcert/mkcert-0disoft
mkcert-0disoft -version
```

Tu `CAROOT` existente funciona tal cual. Actualiza con `brew update && brew upgrade 0disoft/mkcert/mkcert-0disoft`.

### Windows (Scoop)

```powershell
scoop bucket add 0disoft https://github.com/0disoft/mkcert
scoop install 0disoft/mkcert-0disoft
mkcert-0disoft -version
```

Actualiza con `scoop update && scoop update mkcert-0disoft`.

### Descarga directa

Descarga el binario para tu plataforma y `SHA256SUMS` desde el [último lanzamiento de 0disoft](https://github.com/0disoft/mkcert/releases/latest) (primer lanzamiento del fork: [v0.14.0](https://github.com/0disoft/mkcert/releases/tag/v0.14.0); `mkcert managed` se incluyó en [v2.2.1](https://github.com/0disoft/mkcert/releases/tag/v2.2.1)):

| Sistema | Sufijo del archivo |
| --- | --- |
| macOS | `darwin-arm64` (Apple Silicon), `darwin-amd64` (Intel) |
| Linux | `linux-amd64`, `linux-arm64`, `linux-arm` |
| Windows | `windows-amd64.exe` (x64), `windows-arm64.exe` (ARM64) |

Verifica las sumas de comprobación con `sha256sum` / `shasum -a 256` (o `Get-FileHash -Algorithm SHA256` en Windows) y luego ejecuta `chmod +x` en macOS/Linux.

### Compilar desde el código fuente

Requiere **Go 1.26.0 o superior** ([go.mod](../../go.mod)):

```sh
tag=v3.13.3
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### Herramientas NSS de confianza para navegadores y paquetes upstream

- **NSS (`certutil`)**: `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch) o `mozilla-nss-tools` (openSUSE).
- **`FiloSottile/mkcert` upstream**: Consulta la [guía de instalación upstream](https://github.com/FiloSottile/mkcert#installation).

### Ayuda de comandos y autocompletado del shell (v3.4)

Usa `mkcert -help` para ver un resumen o solicita ayuda para un comando gestionado. La ayuda funciona sin una CA inicializada.

```sh
mkcert managed renew --help
mkcert managed rollback --help
```

Ejecuta la línea correspondiente en tu shell actual. Los scripts generados completan indicadores de nivel superior, comandos gestionados y sus opciones tanto para `mkcert` como para `mkcert-0disoft`. Si está instalado con este último nombre, reemplaza el ejecutable en el comando.

| Shell | Activar en esta sesión |
| --- | --- |
| Bash | `source <(mkcert completion bash)` |
| Zsh | `autoload -Uz compinit && compinit && source <(mkcert completion zsh)` |
| Fish | `mkcert completion fish \| source` |
| PowerShell | `mkcert completion powershell \| Out-String \| Invoke-Expression` |

Para revisar un script primero, redirige la salida a un archivo, por ejemplo `mkcert completion bash > mkcert.bash`. Para emitir un certificado para un nombre de host llamado literalmente `completion`, usa `mkcert -- completion`.

## Qué añade este fork

| Capacidad | Comandos |
| --- | --- |
| Inspeccionar confianza y registro de la CA local | [`-status` y `-diagnose`](#inspección-y-diagnóstico-de-confianza) |
| Diagnosticar confianza, pares PEM y endpoints en vivo | [`-diagnose -config`](#diagnóstico-de-un-proyecto) |
| Previsualizar y reutilizar pares PEM válidos | [`-plan`, `-ensure` y `-days`](#certificados-de-corta-duración-y-reutilización) |
| Manifiestos declarativos de proyecto (v1–v5) | [`-config`, `-check` y `-entry`](#configuraciones-de-proyecto-v1v5) |
| Comprobaciones de endpoints TLS y mTLS en vivo | [`-verify-tls` y `-verify-project`](#verificación-de-endpoints-tls-y-mtls-en-vivo) |
| Despliegues Docker Compose y disponibilidad de Node | [`-deploy-project` y `-check-project-ready`](#despliegues-con-docker-compose-y-disponibilidad-de-node) |
| Confianza pública entre máquinas y rotación de CA | [`-export-ca`, `-trust-ca`, `-rotate-ca`](#exportación-confianza-y-rotación-de-una-ca-local) |
| Despliegues PEM gestionados y rotación reanudable | [`mkcert managed`](#proyectos-gestionados-v3) |

## Almacenes raíz compatibles

mkcert gestiona los almacenes del sistema de macOS/Windows, `update-ca-trust`/`update-ca-certificates`/`trust` en Linux, Firefox (macOS/Linux), Chrome/Chromium (en Linux, M146+ usa `$XDG_DATA_HOME/pki/nssdb` por defecto, teniendo prioridad `~/.pki/nssdb`) y `cacerts` de Java (cuando `JAVA_HOME` está definido).

Define `TRUST_STORES` con una lista separada por comas de `system`, `nss`, `java` o `none` para limitar qué almacenes se inspeccionan o actualizan.

## Inspección y diagnóstico de confianza

- **`-status`**: Comprobación de solo lectura de la CA pública activa (ruta, huella SHA-256, expiración) y del estado `registered` / `trusted` por almacén (`-json` emite `schema_version: 1`).
- **`-diagnose`**: Añade `reason_code` (`ca_missing`, `profile_missing`, `tool_missing`, `permission_denied`, `inspection_timeout`, `trusted_elsewhere`, `trust_policy_incomplete`) y sugerencias `next_action` sin tocar la clave privada.
  - En macOS, si `-diagnose` informa `trust_policy_incomplete`, revisa la entrada del almacén y ejecuta `mkcert -install -repair-macos-trust`.

```sh
mkcert -status
TRUST_STORES=system,nss mkcert -diagnose -json
```

### Diagnóstico de un proyecto

```sh
mkcert -diagnose -config mkcert.json
mkcert -diagnose -config mkcert.json -entry web -live -timeout 5s -json
```

Comprueba la CA activa, los almacenes de confianza seleccionados y si cada par PEM del proyecto puede reutilizarse (`-live` también sondea endpoints en configuraciones v2–v5; devuelve código de salida `0` al completar el diagnóstico, o usa `-check -config` / `-verify-project` para hacer fallar scripts ante emisiones pendientes o discrepancias TLS).

## Certificados de corta duración y reutilización

La vigencia predeterminada de los certificados finales es de 2 años y 3 meses (limitada por la expiración de la CA). Puedes cambiarla con `-days N` (1–823).

- **`-ensure`**: Reutiliza un par PEM existente cuando los SAN, el tipo de clave, el uso y la CA coinciden y queda más del 10% (o >30 días) de vigencia; de lo contrario, lo crea o renueva de forma atómica (`.mkcert-ensure.lock`).
- **`-plan`**: Vista previa de solo lectura de `-ensure` (`create`, `renew`, `reuse`, `failed`) sin inicializar la CA ni leer su clave privada.

```sh
mkcert -plan -json -ecdsa -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
mkcert -ensure -json -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

## Configuraciones de proyecto (v1–v5)

Guarda las entradas de certificados en `mkcert.json` (las rutas son relativas al archivo de configuración y deben apuntar dentro de directorios existentes del proyecto):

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

| Esquema | Añade | Archivo |
| --- | --- | --- |
| v1 | Entradas de certificado (`id`, `names`, `ecdsa`, `client`, `days`) | [v1 schema](../../schema/mkcert-project-v1.schema.json) |
| v2 | `endpoints` en vivo (`address`, `server_name`) para `-verify-project` | [v2 schema](../../schema/mkcert-project-v2.schema.json) |
| v3 | Endpoints mTLS (`client_entry`, `health_path`) | [v3 schema](../../schema/mkcert-project-v3.schema.json) |
| v4 | Mapeo de despliegue Docker Compose (`compose_file`, `compose_service`) | [v4 schema](../../schema/mkcert-project-v4.schema.json) |
| v5 | Sondeos de confianza del runtime de Node para `-check-project-ready` | [v5 schema](../../schema/mkcert-project-v5.schema.json) |

Para autocompletado en VS Code, asigna `json.schemas` en `.vscode/settings.json` al archivo de esquema correspondiente.

### Verificación de endpoints TLS y mTLS en vivo

- **Endpoint único**:
  ```sh
  mkcert -verify-tls localhost:8443 -timeout 5s -config mkcert.json -entry web -json
  ```
- **Endpoints de proyecto (v2+)**:
  ```sh
  mkcert -verify-project -config mkcert.json -timeout 5s -json
  ```
- **Comprobación de mTLS y rechazo sin autenticación (v3+)**: Añade `-mtls` para presentar `client_entry` y verificar HTTP `2xx` en `health_path`; añade `-require-client-cert` para comprobar que TLS rechaza peticiones sin certificado de cliente; añade `-wait` para reintentar conexiones rechazadas o certificados obsoletos dentro de `-timeout`.
  ```sh
  mkcert -verify-project -config mkcert.json -entry web -mtls -require-client-cert -wait -timeout 20s -json
  ```
- **Entornos aislados (Docker / WSL / CI)**: Exporta un paquete de CA o solapamiento y fija su huella SHA-256 mediante `-ca-bundle` y `-sha256` (no requiere `CAROOT` ni claves privadas del servidor):
  ```sh
  mkcert -verify-project -config mkcert.json -ca-bundle dev-roots.pem -sha256 "$MKCERT_ACTIVE_CA_SHA256" -json
  ```

### Despliegues con Docker Compose y disponibilidad de Node

Asocia los servicios en un `project.json` v4 (`compose_file` + `compose_service` + `endpoints`) con directorios de certificados montados por bind:

```sh
mkcert -deploy-project plan -config project.json
mkcert -deploy-project apply -config project.json -timeout 15s
mkcert -deploy-project recover -config project.json -timeout 15s -json
```

`apply` valida los certificados existentes, actualiza y reinicia solo los servicios modificados, verifica los endpoints en vivo y revierte automáticamente ante fallos (el estado de recuperación reside bajo el `CAROOT` base).

Para los sondeos de disponibilidad de Node v5 (`examples/compose-node-readiness`), ejecuta:

```sh
mkcert -check-project-ready -config project.json -timeout 10s -json > readiness.json
```

## Exportación, confianza y rotación de una CA local

- **Exportar CA pública** (`-overlap` incluye la raíz actual y la siguiente durante una rotación):
  ```sh
  mkcert -export-ca -cert-file rootCA.pem
  mkcert -export-ca -overlap -cert-file dev-roots.pem -json
  ```
- **Confianza de CA pública entre máquinas** (mantén `rootCA-key.pem` en el host emisor):
  ```sh
  mkcert -plan -trust-ca rootCA.pem -sha256 "$fingerprint" -json
  mkcert -trust-ca rootCA.pem -sha256 "$fingerprint"
  mkcert -untrust-ca "$fingerprint"
  ```
- **Rotación de CA local sin tiempo de inactividad** (mantén `CAROOT` en el directorio original y elige un `--next-caroot` vacío):
  ```sh
  mkcert -rotate-ca prepare -next-caroot "$next_caroot" -json
  mkcert -rotate-ca status -check-trust -json
  mkcert -rotate-ca activate
  mkcert -config mkcert.json # Reissue leaf certs and reload servers
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - Usa `mkcert -rotate-ca rollback` antes de `retire` para revertir la emisión; usa `mkcert -rotate-ca migrate` para actualizar el estado de rotación v1.
  - Añade `-require-project-ready` (y `-mtls` si aplica) en `retire` tras `-deploy-project apply` para condicionar el retiro a los endpoints de Compose y los sondeos de confianza de Node.

## Proyectos gestionados (v3)

`mkcert managed` guarda cada generación de despliegue en un directorio de estado explícito (`--state`, `--ca`, `--project`) y lo monta en solo lectura dentro de los contenedores Compose en `/run/mkcert` (`tls.crt`, `tls.key` y `ca.pem`). Los [manifiestos v6](../../schema/mkcert-project-v6.schema.json) existentes siguen funcionando. Las nuevas autoridades usan v3 por defecto. Usa [v7](../../schema/mkcert-project-v7.schema.json) para múltiples destinos de archivo y hasta un proyecto Compose que comparta una generación.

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

Cada directorio de archivos recibe sus certificados seleccionados y un `deployment.json` v1. Las comprobaciones referencian un despliegue por ID. El campo `target` de una comprobación Compose selecciona un enlace. Por defecto, `apply`, `resume` y `rollback` operan sobre el proyecto. Cancela el registro antes de eliminar o mover destinos de archivo activos.

En los [informes v3](../../schema/mkcert-managed-report-v3.schema.json), lee `operation` en lugar de `action` y usa `authority.projects[ID]` incluso para un solo proyecto. Cada entrada tiene su propio `revision` y un `pending_plan` opcional. Pueden ejecutarse despliegues independientes mientras otro proyecto espera aprobación. Los directorios de archivos y proyectos Compose en conflicto quedan reservados. La rotación de CA espera a los despliegues pendientes. La validez del plan depende de la época de la CA y de la revisión y generación activa del proyecto seleccionado.

### Iniciar un despliegue de archivos (v3.9)

Ejecuta en un nuevo directorio de proyecto. Omite `init` para una autoridad existente. Reemplaza `PLAN_ID` por el ID de `plan`. Estos pasos no instalan confianza.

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

- `scaffold` valida y crea un nuevo manifiesto. Se niega a sobrescribir archivos. El preajuste predeterminado `file` escribe un proyecto v6 con certificado `api` (nombre predeterminado `localhost`). `multi` usa v7 con `local-tls` y `worker-tls`. El preajuste v6 `compose` espera el servicio `web` en `compose.yaml`. El preajuste v6 `mtls` añade un certificado de cliente y una comprobación `/health` autenticada. Ambas comprobaciones usan `127.0.0.1:8443`. Adapta el servicio, los nombres y el puerto antes de aplicar.
- `context show` y `context clear` inspeccionan y eliminan los valores predeterminados bajo el directorio de configuración de usuario (`mkcert-0disoft/context.json`). Los valores predeterminados se aplican entre directorios a comandos compatibles con `--state`. Los indicadores explícitos prevalecen. Proporcionar tanto `--state` como `--ca`, o usar `--no-context`, omite todos los valores predeterminados. Cambiar el estado o la CA descarta el proyecto guardado. `--all`, el retiro y el estado por plan lo ignoran. `unregister` requiere un proyecto explícito. Los objetivos heredados se imprimen en stderr.
- `resolve` lee la generación seleccionada de un directorio de despliegue de confianza, verifica el par PEM, la huella y la firma del emisor, e imprime rutas absolutas sin contenido de clave. Un `deployment_id` vacío significa descargar el par. `--watch` espera al primer manifiesto y transmite instantáneas modificadas como líneas JSON. El sondeo (predeterminado 1s, mínimo 100ms) puede pasar por alto fases cortas. Material inválido finaliza la transmisión con un error. Consulta [Node.js](../../examples/resolve/load.mjs), [Go](../../examples/resolve/main.go) y [Python](../../examples/resolve/load.py) para carga única con `mkcert` en PATH.

### Políticas de despliegue e informes de auditoría (v3.8)

El [esquema 8](../../schema/mkcert-project-v8.schema.json) extiende v7 sobre estado v3. Para activarlo, establece `schema_version` en 8 y añade uno o ambos campos de abajo. Este fragmento supone los destinos `local` y `gateway` y cuatro comprobaciones `external_tls` existentes. Usa v3.8 o posterior para proyectos con políticas. Los manifiestos v6 y v7 existentes no necesitan cambios.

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

Reemplaza `PLAN_ID` por el ID del plan devuelto. `rollout` requiere al menos dos destinos. Asigna cada destino exactamente una vez. Las etapas y sus destinos se ejecutan en orden, y toda comprobación local configurada debe pasar. `observe` espera una duración positiva de Go y vuelve a comprobar la etapa al final. `require_previous_healthy` vuelve a comprobar la etapa anterior antes de continuar. Un destino de archivo expone el candidato bajo `staged` hasta que todo el plan se confirma. Las etapas Compose hacen converger cada servicio vinculado a ese destino.

Con `rollback_stage`, una etapa fallida restaura sus destinos modificados en orden inverso. Corrige la causa y usa `managed resume --state STATE --ca dev --plan PLAN_ID` para finalizar la recuperación y reintentar con el mismo candidato. `rollback_all` revierte todo el plan. Usa un nuevo plan tras una reversión completa. La selección manual con `--deployment` no puede anular el orden de la política. A partir de v3.13, mantén `rollout` para la rotación de CA mTLS gestionada y verifica el orden con `rotation-plan`.

Una política `approval` bloquea automáticamente el despliegue, incluyendo `renew --apply` y `watch --apply`. Asigna cada comprobación externa exactamente a una entrada requerida o grupo. Cada grupo cuenta firmas válidas de claves de verificador distintas. El ejemplo necesita `primary` más dos claves distintas en `remote`. La salida 4 significa que el candidato espera prueba. Usa los pasos de desafío, atestación, envío y reanudación de abajo. El resumen firmado del proyecto cubre ambas políticas. Los cambios en el proyecto o candidato invalidan la aprobación anterior. El retiro de CA sigue necesitando cobertura en vivo para cada certificado. Sin política de aprobación, `--require-external-tls` sigue exigiendo todas las comprobaciones externas.

`history` enumera los planes retenidos, incluidos los proyectos retirados. `inspect` selecciona un plan. En `audit.plans`, compara las huellas anterior y candidata junto con la fase, resultados de etapa, estado de pruebas y tiempos de ejecución. Un candidato revertido puede no seguir activo. La medición de tiempos comienza con operaciones ejecutadas por v3.8; los registros antiguos omiten valores desconocidos. La poda del historial elimina los registros de ejecución junto con su plan.

### Observación muestreada, aprobación por lotes y vistas previas de recuperación (v3.12)

Para comprobaciones repetidas, selecciona el [esquema 9](../../schema/mkcert-project-v9.schema.json) y usa esta etapa en `rollout.stages`. Conserva `observe` de v8 para una sola comprobación al final. Elige solo uno de los dos campos por etapa.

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

La comprobación inicial de despliegue se ejecuta por separado. Este ejemplo muestrea la etapa 12 veces, empezando a los 5 segundos. Cada muestra verifica los archivos desplegados o el estado de Compose y los sondeos locales configurados. La última muestra coincide con el límite de duración, incluso para un intervalo parcial. Un intervalo perdido cuenta como fallo. El tercer fallo consecutivo o un mínimo inalcanzable activa la política de fallo existente. La tolerancia de fallos consecutivos es cero por defecto. Usa un intervalo positivo no mayor que la duración, con un máximo de 10.000 muestras. Una ventana interrumpida se reinicia por completo al reanudar. Inspecciona `plan.stage_runs[].observation` para ver los conteos.

```sh
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --outstanding --out-dir challenges
mkcert managed attest --challenge-dir challenges --key verifier.key --out-dir proofs
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof-dir proofs
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation resume --format table
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation rollback --format table
```

- Usa directorios dedicados por plan. Transfiere los desafíos a los hosts verificadores y devuelve los archivos JSON firmados. Ejecuta `attest` una vez por clave verificadora en su propio host; omite desafíos de otras claves. Mantén las claves privadas en los hosts verificadores. Los comandos de archivo único existentes siguen funcionando.
- `--outstanding` reutiliza desafíos no expirados y excluye las comprobaciones ya satisfechas. Cada desafío dura 15 minutos. Usa directorios de salida nuevos al reemplazar desafíos expirados. Los archivos diferentes nunca se sobrescriben. El envío valida todo el directorio antes de guardar y acepta duplicados exactos sin contarlos dos veces. Consulta `batch.approvals` para los requisitos restantes. Ejecuta `managed resume --state STATE --ca dev --plan PLAN_ID` cuando esté listo.
- Las vistas previas de recuperación se aplican a los planes de despliegue. Inspeccionan el estado guardado y artefactos locales sin contactar servicios en vivo ni modificar el plan. Consulta `diff.recovery` para el estado de artefactos, bloqueadores, impacto de aprobación y compensación de etapas. `--deployment ID` selecciona un objetivo de despliegue manual donde esté permitido. Una reversión completa incluye etapas anteriores. Las comprobaciones en vivo siguen ejecutándose durante la ejecución.

### Historial de ejecución (v3.10)

```sh
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20 --cursor TOKEN
mkcert managed history --state ./state --ca dev --operation rollback --limit 10
```

- Sin límite, `history` sigue devolviendo todas las coincidencias. Establece `--limit` entre 1 y 1000 y pasa `audit.next_cursor` como `TOKEN` con los mismos filtros. La ausencia de cursor indica la última página. Esta es una vista en vivo; los planes actualizados entre peticiones pueden desplazarse.
- Los planes ejecutados aparecen primero (la ejecución más reciente primero), seguidos por los planes no ejecutados por fecha de creación. `--since` acepta una duración positiva como `30d` o `24h` y excluye planes sin fecha. `--operation` coincide con el tipo de plan (`deploy`, `retire`) o la última acción (`apply`, `resume`, `rollback`). `--status` coincide con una fase del plan o el resultado de la última ejecución (`success`, `failed`, `awaiting_external`).
- Las nuevas ejecuciones usan un segmento JSONL atómico por ID de ejecución bajo `plans/PLAN_ID.json.events/`. Cada segmento tiene un límite de 1 MiB. Los arreglos heredados `.json.runs` siguen siendo legibles. Las versiones anteriores no pueden ver los nuevos eventos. La caché desechable `history-index/` se reconstruye bajo demanda; la primera consulta tras actualizar puede leer todos los planes retenidos.
- Comprueba `deployment_status` y `audit_status` de forma independiente. Si un comando termina con `audit_write_failed` y el estado del despliegue es `complete`, el despliegue se confirmó. Comprueba `managed status --plan PLAN_ID` antes de reintentar. Restaura el almacenamiento de auditoría por separado. La aprobación externa sigue usando el código de salida 4.

### Despliegues progresivos (v3.2)

Para un proyecto v7 con al menos dos destinos, comienza con un plan de despliegue normal. El ejemplo siguiente prepara el consumidor de archivos, lo revierte y luego despliega ambos destinos desde el mismo candidato.

```sh
mkcert managed apply --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed status --state STATE --ca dev --plan PLAN_ID
mkcert managed rollback --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment gateway
```

Lee `plan.rollout` por ID de despliegue. Un paso exitoso con fase `staged` deja el proyecto reservado. Los consumidores de archivos ya deberían estar sirviendo la generación preparada. Usa `resume` sin selector para procesar todos los objetivos restantes. El último paso vuelve a comprobar todo el proyecto antes de confirmar o solicitar aprobación externa. Revertir un objetivo mientras espera aprobación borra la evidencia previa. Repite una reversión de objetivo interrumpida antes de avanzar.

Después de confirmar, solo está disponible la reversión completa del proyecto. Usa la aplicación completa del proyecto o una política de despliegue declarada para el solapamiento de confianza mTLS. Cambiar el destino Compose requiere la aplicación completa del proyecto. Mantén todos los escritores en v3.2 o superior una vez creados diarios de plan progresivos.

### Migrar una autoridad v2 gestionada

Detén los escritores, haz copia de seguridad del estado original y finaliza los planes pendientes y la rotación de CA. Ejecuta una vez por CA con una raíz de destino separada e inexistente. Protege ambas copias de las claves privadas.

```sh
mkcert managed upgrade --state OLD --ca dev --check
mkcert managed upgrade --state OLD --ca dev --out NEW
mkcert managed upgrade --state NEW --ca dev --verify
```

Mantén OLD en su ruta original para los montajes existentes y el registro de migración. La transferencia congela OLD y conserva la identidad de la CA y el historial de despliegues. Reintenta una transferencia interrumpida con el mismo `--out`. Recrea los planes no aplicados. Para volver atrás antes de modificar la autoridad migrada o iniciar un despliegue, ejecuta `mkcert managed upgrade --state NEW --ca dev --revert`. Tras confirmar cambios, continúa con NEW. El estado v2 existente permanece en modo heredado hasta la migración. Usa `init --compat-v2` solo para crear estado heredado.

### Validar antes de registrar

```sh
mkcert managed validate --config project-v6.json
mkcert managed validate --config project-v6.json --ca dev --compose
```

Ejecuta esta comprobación de solo lectura antes de inicializar una CA o crear un directorio de estado. Usa el `ca_id` del manifiesto salvo que `--ca` especifique el ID esperado. Añade `--compose` para resolver la configuración de Compose y verificar que existan los servicios referenciados. El informe JSON incluye `validation.compose_status`. Para entradas inválidas, el comando sale con código distinto de cero e informa `reason_code`, `validation.field` y `validation.resource_id` cuando se puede identificar un certificado, objetivo o comprobación. La disponibilidad TLS en vivo y de la aplicación se comprueban durante el despliegue.

### Probar la demo de Compose

Copia [examples/compose-node-readiness](../../examples/compose-node-readiness) con los puertos `8443` y `8080` libres (configura nginx en `/run/mkcert/tls.crt` y `/run/mkcert/tls.key`; sustituye `mkcert` por `mkcert-0disoft` si lo instalaste con Homebrew/Scoop):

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

- Inspecciona el estado con `mk status --plan PLAN_ID`, continúa ejecuciones interrumpidas con `mk resume --plan PLAN_ID` o restaura la generación anterior con `mk rollback --plan PLAN_ID`.
- **Despliegues incrementales en Compose**: Los certificados sin cambios se reutilizan mediante `certificate_artifacts`. `apply` gestionado lee la clave privada de la CA solo cuando necesita firmar un certificado y ejecuta las comprobaciones configuradas contra los servicios en vivo antes de confirmar el despliegue. `--parallel N` (predeterminado `2`, máximo `4`) controla la concurrencia, y `--group GROUP_ID` permite que `rollback` restaure un único grupo de dependencias fallido antes de `resume`.
- **CA compartida**: Registra múltiples manifiestos contra una misma `--ca` usando distintos valores de `--project ID` (`authority.projects` rastrea cada proyecto).

### Desplegar en una aplicación local

Para una aplicación que se ejecuta directamente en el mismo host, asigna al proyecto un directorio `file_target` dedicado relativo a su manifiesto. El directorio debe estar vacío cuando se reclama por primera vez. Mantenlo fuera del control de versiones y concede a la aplicación acceso de lectura.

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

Usa los comandos normales `register`, `plan` y `apply`. Haz que la aplicación lea `local-tls/deployment.json` como una instantánea única y use una sola generación para ambas rutas PEM. La versión del esquema es `1`. En `staged` o `reverting`, carga `staged` para que las comprobaciones en vivo puedan ver el candidato. En `active`, usa `active`. Una generación seleccionada `null` significa que no hay ningún par gestionado que cargar. Recarga cuando cambie el `deployment_id` seleccionado. Resuelve `certificates.api.cert_file`, `certificates.api.key_file` y `ca_file` de forma relativa a `local-tls`. El archivo de CA contiene el certificado público del emisor.

La comprobación opcional `host` solicita `http://127.0.0.1:8080/ready`. Haz que la aplicación realice su propia petición HTTPS y devuelva HTTP 200 con `{"status":"ready","peer_leaf_sha256":"<observed SHA-256 fingerprint>"}`. mkcert compara la huella con el certificado emitido. Cada comprobación `host` también requiere una comprobación TLS para el mismo certificado.

`resume` conserva el ID de despliegue preparado. `rollback` cambia el manifiesto de vuelta a la generación verificada anterior, o a `inactive` tras revertir el primer despliegue. Cancelar el registro desactiva el manifiesto una vez retirados los consumidores de archivos. Las generaciones exportadas permanecen en el directorio de destino para los consumidores de archivos y la reversión.

### Comprobar y aplicar renovaciones de certificados

```sh
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --check
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --apply
```

`--check` informa la acción, el motivo, la expiración actual y la ventana de renovación de cada certificado en `renewal.certificates`. Solo necesita el certificado público de la CA. El estado de salida `0` significa que todos los certificados pueden reutilizarse, `3` significa que uno o más requieren emisión y `1` significa que la comprobación fue bloqueada o falló. Omite `--project` cuando la CA tiene un único proyecto registrado.

Ejecuta `--apply` directamente desde un programador o tarea de CI para una pasada de renovación. Un proyecto con certificados reutilizables no necesita nuevos planes, artefactos ni llamadas a Compose. Cuando se necesita emisión, el comando devuelve el ID del plan de despliegue normal y lo aplica, incluida la publicación de archivos y comprobaciones en vivo cuando están configuradas. Usa `managed resume --plan ID` o `managed rollback --plan ID` para un plan pendiente. Mientras hay una rotación de CA en curso, el informe incluye `renewal.rotation_ca_sha256`. Usa el flujo de despliegue normal para cambios solo de configuración y rotación de CA.

Para una CA compartida, añade `--all` para informar o renovar cada proyecto registrado:

```sh
mkcert managed renew --state STATE --ca dev --all --check --parallel 2
mkcert managed renew --state STATE --ca dev --all --apply
```

`renewal.projects` lista los resultados por orden de ID de proyecto, con las decisiones de certificado de cada proyecto y el ID del plan cuando corresponda. La comprobación de solo lectura informa todos los proyectos usando hasta `--parallel` evaluaciones simultáneas. Cualquier error tiene prioridad sobre el código de salida `3`. Apply procesa un proyecto a la vez y se detiene ante el primer fallo o aprobación pendiente. Los proyectos completados permanecen confirmados y los posteriores quedan marcados como `not_run`. Resuelve un plan pendiente con `resume` o `rollback` y luego vuelve a ejecutar el lote para reevaluar el estado actual.

Añade `--require-external-tls` a `renew --apply` para exigir aprobación en cada despliegue creado por esa ejecución. Un proyecto que necesite renovación debe tener una comprobación `external_tls` para este modo. El código de salida `4` identifica el plan en espera.

### Vigilar ventanas de renovación y despliegues (v3.7)

```sh
mkcert managed watch --state STATE --ca dev --all --live --once
mkcert managed watch --state STATE --ca dev --project app --events jsonl
mkcert managed watch --state STATE --ca dev --all --parallel 2 --apply
```

`watch` se ejecuta en primer plano sobre estado v3. Comienza con el primer comando para inspeccionar una vez. Solo `--apply` habilita la emisión y el despliegue, incluida la primera emisión. `--all` incluye proyectos recién registrados. Para limitar el alcance, selecciona `--project ID` u omite ambos selectores para una autoridad de un solo proyecto. Detén con Ctrl+C. Reinicia el comando tras un reinicio del sistema para reevaluar inmediatamente.

- Los proyectos se ejecutan de forma independiente con hasta `--parallel` trabajadores (predeterminado 2, rango 1–4). Watch despierta en la ventana de renovación más próxima o en el siguiente sondeo (`--interval 5m`, mínimo 1s). Los fallos reintentan con retroceso exponencial desde 1s hasta el menor valor entre 5 minutos y el intervalo. La rotación de CA bloquea la renovación.
- `--live` también comprueba las generaciones de archivo confirmadas, la configuración y disponibilidad de contenedores Compose y las comprobaciones TLS/mTLS locales configuradas frente a las huellas finales guardadas. La deriva por sí sola nunca dispara un redespliegue. Resuelve los planes interrumpidos por separado. Los despliegues pendientes omiten las comprobaciones de generación activa.
- Añade `--require-external-tls` a `--apply` para exigir prueba externa en nuevos despliegues. Watch nunca aprueba ni reanuda planes pendientes. `approval.overdue` marca comprobaciones sin resolver tras `--approval-timeout` (predeterminado 24h desde la última actualización del archivo del plan). Inspecciona con `managed doctor` y usa el flujo normal de desafío, envío y reanudación.
- La salida estándar sigue el [esquema de eventos JSON Lines](../../schema/mkcert-managed-watch-v1.schema.json). Las observaciones sin cambios se suprimen dentro de cada proceso. Usa `--once` para CI. La precedencia de salida es fallo o deriva (1), aprobación pendiente incluido listo para reanudar (4), emisión necesaria o por expirar (3), luego éxito (0).

### Vigilancia persistente y servicios de usuario (v3.11)

```sh
mkcert managed watch --state STATE --ca dev --all --persist --once
mkcert managed events --state STATE --ca dev --project app --since 24h
mkcert managed events --state STATE --ca dev --cursor 42 --follow
```

- `--persist` guarda los puntos de control del proyecto y el historial de eventos JSONL en `watch.json` bajo la autoridad antes de imprimir. Cada evento tiene un `event_id` y un `sequence` creciente dentro de esa autoridad. Al reiniciar se vuelven a comprobar de inmediato los certificados y el estado actuales. Los puntos de control coincidentes restauran la supresión de duplicados y el conteo de fallos usado para los reintentos. Una comprobación `--once` sin cambios puede no imprimir nada conservando su código de salida.
- Cada consumidor guarda su último número de secuencia procesado y lo pasa como `--cursor` exclusivo (reemplaza 42 arriba). `--follow` sondea cada segundo. La retención es de siete días, como máximo 4.096 eventos y 8 MiB incluidos los puntos de control. Los registros antiguos se recortan al escribir. Un cursor expirado devuelve un error; omítelo para reproducir el historial disponible. Los filtros de proyecto excluyen los eventos de toda la autoridad.
- El planificador distribuye las comprobaciones periódicas hasta un 5% (máximo 30s) antes de sus vencimientos. Actualiza el registro al menos cada cinco minutos o en el intervalo configurado si es menor. La publicación sigue comprobando revisiones actuales y reservas de recursos. Solo se ejecuta un vigilante continuo o persistente por autoridad.

```sh
mkcert managed service install --state STATE --ca dev --all --dry-run
mkcert managed service install --state STATE --ca dev --all
mkcert managed service status --state STATE --ca dev
mkcert managed service uninstall --state STATE --ca dev
```

Instala desde una ubicación de binario estable. El servicio de usuario se inicia de inmediato y al iniciar sesión mediante el Programador de tareas de Windows, un LaunchAgent de macOS o systemd de Linux con gestor de usuario. Fija rutas absolutas, ignora el contexto guardado en tiempo de ejecución y siempre persiste eventos. Usa `--project ID` en lugar de `--all` para vigilar un solo proyecto. Previsualiza con `--dry-run` antes de instalar. **Solo añadir `--apply` a `install` habilita la emisión y el despliegue automáticos.** Detén primero los vigilantes en primer plano. Para cambiar ajustes o mover el binario, desinstala y vuelve a instalar. La eliminación deja intactos la CA, los certificados y el historial de eventos.

### Renovar proyectos independientes en paralelo (v3.1)

Usa `--all --independent` en estado v3 para continuar más allá de fallos individuales y esperas de aprobación. Cada proyecto se confirma por separado. `--parallel` limita los proyectos simultáneos (predeterminado 2, rango 1–4). La rotación de CA sigue bloqueando la renovación.

```sh
mkcert managed renew --state STATE --ca dev --all --independent --apply --parallel 2 --require-external-tls
mkcert managed renew --state STATE --ca dev --all --independent --check
mkcert managed renew --state STATE --ca dev --all --independent --resume-ready
```

Lee cada fila de `renewal.projects[]` para obtener su `project_id`, `plan_id` y `approval.outstanding_checks`. Para cada comprobación pendiente, ejecuta los pasos de desafío, atestación y envío de abajo. Repetir `apply` mantiene los planes pendientes. `check` informa `approval.ready` sin promover certificados preparados.

`--resume-ready` considera **todos** los despliegues que ya esperan verificación externa bajo la CA, incluidos los planes iniciados individualmente. No inicia planes nuevos, vuelve a validar pruebas y comprobaciones locales y usa las opciones de cada plan guardado. Usa `resume --plan ID` para limitar el alcance a un solo plan. Resuelve los despliegues interrumpidos por separado mediante `resume` o `rollback`.

Usa `summary` para los conteos. `ready_to_resume` es un subconjunto de `awaiting_external`. La precedencia de salida es fallo (1), aprobación pendiente (4), emisión necesaria en comprobación (3), luego éxito (0). El éxito parcial nunca deshace otros proyectos.

### Anular registro de un proyecto y podar despliegues

Elimina los contenedores Compose del proyecto o retira sus consumidores de archivos antes de anular su registro. Para un proyecto desplegado solo con archivos o un despliegue Compose antiguo sin registros de motor Docker, usa `--confirm-inactive` tras retirar sus consumidores. Los contenedores Compose en ejecución o detenidos, los montajes bind en el motor inspeccionado, los planes pendientes y la rotación de CA pueden bloquear la anulación del registro.

```sh
mkcert managed unregister --state STATE --ca dev --project PROJECT_ID
mkcert managed prune --state STATE --ca dev
mkcert managed prune --state STATE --ca dev --apply
```

`prune` previsualiza la disposición de cada artefacto. `--apply` elimina los artefactos Compose elegibles tras actualizar el inventario de montajes. Los despliegues activos, directorios PEM reutilizados, planes reanudables y artefactos de reversión permanecen disponibles. Los despliegues solo de archivos y artefactos sin un motor Docker registrado coincidente permanecen en su lugar. Mantén los archivos Compose gestionados dentro del ciclo de vida del motor registrado y finaliza cualquier cambio manual de contenedores antes de limpiar. Los planes históricos siguen disponibles mediante `status --plan`.

### Previsualizar y diagnosticar proyectos gestionados (v3.6)

```sh
mkcert managed diff --state STATE --ca dev --project app --format table
mkcert managed doctor --state STATE --ca dev --all --format summary
mkcert managed status --state STATE --ca dev --project app --deployment local --format json
```

Sobre estado v3, `diff`, `doctor` y `status` aceptan `--format json|table|summary`. JSON sigue siendo el predeterminado. Usa el [esquema de informe v3](../../schema/mkcert-managed-report-v3.schema.json) para automatización. Estas inspecciones no emiten certificados, no guardan planes ni inician servicios. Toman bloqueos de autoridad, por lo que una inspección larga puede retrasar escrituras.

- `diff` previsualiza una aplicación completa de la configuración registrada. Selecciona un proyecto u omite el ID para una CA de un solo proyecto. Añade `--require-external-tls` para previsualizar un plan bloqueado por aprobación. `--deployment ID` filtra filas de destino y conteos. Las decisiones de certificado y el alcance de aprobación siguen siendo de todo el proyecto. Una aplicación completa publica una nueva generación de archivos incluso cuando todos los certificados son reutilizables. Compose `converge` enumera los servicios seleccionados para Compose up; Docker decide qué contenedores reemplazar. `detach` deja los servicios antiguos en ejecución. Cuando la información de Compose no esté disponible, comprueba `diff.unknown` antes de continuar, incluso con código de salida 0.
- `doctor` comprueba la CA pública, ubicaciones de confianza registradas, registro, decisiones de certificado, artefactos guardados, generaciones de archivos publicadas, configuración de Compose y disponibilidad de contenedores, y planes pendientes incluidas pruebas externas. Usa `--all` o `--project ID`. Los despliegues pendientes informan el estado de recuperación o aprobación por separado de las decisiones normales de renovación. Cada incidencia tiene un arreglo de argumentos `next_command` para revisión. Salida 0 significa que no se detectaron incidencias; salida 1 con `action_required` significa revisar los hallazgos. Esto no prueba endpoints TLS en vivo ni disponibilidad de la clave de firma.
- `status` acepta `--project ID` y/o `--deployment ID` para filtrar destinos activos. Consulta un plan guardado por separado con `--plan ID`. Para manifiestos v6 el ID de destino predeterminado es `default`.

### Estado gestionado e historial (v3.5)

La renovación independiente lee la instantánea de cada proyecto bajo su bloqueo de proyecto. La publicación vuelve a comprobar el último índice, escribe solo instantáneas modificadas y reemplaza atómicamente el índice. El estado v3 existente funciona sin migración. Los informes completos siguen incluyendo todos los proyectos.

```sh
mkcert managed prune --state STATE --ca dev --history
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d --apply
```

Cualquier opción de historial selecciona únicamente instantáneas v3 y planes guardados. Previsualiza primero. Consulta `prune.history` para ver IDs, tamaños y motivos, y `prune.reclaimable_bytes` para el tamaño total estimado de archivos cuando existan entradas elegibles. Con `--apply`, los planes eliminados ya no pueden consultarse con `status --plan`. Los artefactos de despliegue se gestionan por separado mediante `prune` simple.

`--history` por sí solo selecciona todos los registros no protegidos. `--keep-generations N` conserva los N archivos más recientes por proyecto por separado para planes e instantáneas, incluidos los registros protegidos. Los planes multiproyecto forman un grupo separado. `--older-than` usa la hora de modificación del archivo y acepta días completos (24 horas cada uno) o duraciones Go como `12h`. Cuando se combinan, ambos filtros deben permitir la eliminación. Las instantáneas activas, planes pendientes y actuales, cadenas de reversión y planes necesarios para comprobar montajes Compose permanecen protegidos. La limpieza toma el bloqueo exclusivo de autoridad.

### Migrar un proyecto heredado

Detén los procesos heredados que escriban certificados, haz copia de seguridad de tu estado anterior e impórtalo en un directorio de estado gestionado:

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### Exigir prueba TLS externa antes de completar el despliegue

Registra una o más comprobaciones `external_tls` con sus valores `verifier_key` Ed25519 inscritos. Usa `--require-external-tls` al planificar el despliegue. La aplicación inicial cambia los servicios al candidato, ejecuta las comprobaciones locales configuradas y sale con estado `4` y fase `awaiting_external`.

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

Envía una prueba reciente para cada comprobación externa. Cada desafío es válido durante 15 minutos y vincula el plan de despliegue, la generación preparada y la huella del certificado final. `resume` verifica las pruebas y vuelve a comprobar la salud local del despliegue antes de marcar la generación como activa. Durante la espera, `managed rollback --plan PLAN_ID` puede restaurar la generación anterior. Para planes v3 usa v3 en ambos hosts. Los desafíos firmados también vinculan la época de la CA, revisión del proyecto e ID de despliegue.

### Rotación de CA reanudable (v3.13)

```sh
mkcert managed rotation-plan --state STATE --ca dev --format table
mkcert managed rotate --state STATE --ca dev --apply
mkcert managed rotate --state STATE --ca dev --resume
mkcert managed rotate --state STATE --ca dev --resume --confirm-retire ROTATION_ID
```

1. Usa `rotation-plan` sobre estado v3 para inspeccionar cobertura, dependencias, planes pendientes y ubicaciones de confianza registradas. Los bloqueadores devuelven salida 1. La salud futura de endpoints y las aprobaciones externas se listan por separado bajo `rotation_plan.unconfirmed`.
2. Inicia una vez con `--apply`. La autoridad registra el ID de rotación y los IDs de plan de proyecto en `rotation-run.json`. El comando prepara la siguiente CA, comprueba la confianza, la activa y migra los proyectos en orden. Si se detiene en `trust`, verifica la nueva raíz pública en las ubicaciones registradas. Usa `managed trust --generation next` con los almacenes previstos o distribuye el paquete público superpuesto como se describe abajo. El flujo no instala confianza del SO automáticamente.
3. Tras una interrupción, corrige el problema informado y usa `--resume`. La salida 4 requiere pruebas externas para el `plan_id` devuelto. Usa los comandos `challenge`, `attest` y `submit` de arriba y luego reanuda. Mantén sin cambios el conjunto de registros. Revisa `rotation.recovery` y usa `managed diff --plan PLAN_ID --operation rollback` para la recuperación del despliegue. Una reversión completa de política necesita un nuevo plan, creado en la siguiente reanudación de rotación.
4. **Detente en `awaiting_confirmation` y verifica que todos los consumidores hayan migrado.** Reemplaza `ROTATION_ID` por `rotation.rotation_id` para autorizar el retiro. La confirmación persiste entre reintentos. El comando redespliega los paquetes mTLS gestionados únicamente con la nueva raíz, luego ejecuta las comprobaciones de retiro existentes y elimina la confianza antigua propia. Un plan de retiro puede requerir pruebas externas nuevas. Comprueba que `rotation.phase` sea igual a `complete`.

Con un despliegue declarado, Compose carga primero ambas raíces con los certificados finales anteriores. Los sondeos TLS y de cliente deben pasar antes de que los nuevos certificados finales avancen en orden de política. Coloca cualquier destino de archivo que exporte el mismo certificado mTLS después del destino Compose. Los archivos no relacionados mantienen su orden de etapa. El solapamiento de confianza preserva la compatibilidad de certificados durante el cambio. Los reinicios de contenedores aún pueden interrumpir conexiones. Mantén todos los escritores en v3.13 o superior durante este flujo. Los comandos individuales de CA abajo siguen disponibles para rotaciones manuales.

### Rotación gestionada de CA y atestación TLS externa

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

Tras `activate-ca`, v3.2 puede reemplazar los pasos de despliegue por proyecto de arriba por un lote de rotación. Ejecútalos antes de planificar el retiro.

```bash
mk renew --all --independent --rotation --check
mk renew --all --independent --rotation --apply --parallel 2
```

`check` sale con código 3 cuando se requiere emisión. Repetir `apply` verifica artefactos ya migrados sin volver a desplegarlos. Añade `--require-external-tls` a `apply` para condicionar cada nuevo despliegue. Tras enviar pruebas, usa `mk renew --all --independent --rotation --resume-ready`. El retiro sigue siendo un plan separado con sus propias pruebas.

Con una CA compartida, el retiro comprueba hasta `--parallel` proyectos a la vez (1–4, predeterminado 2) e informa los resultados en orden de ID de proyecto bajo `project_checks`. Vuelve a comprobar la configuración y la evidencia tras las comprobaciones en vivo y elimina las entradas de confianza secuencialmente.

Para exigir verificación TLS firmada desde un runner de CI externo o un host remoto antes del retiro:

1. Genera una clave Ed25519 en el verificador (`mkcert managed verifier-keygen --out verifier.key`) y añade su `verifier_key` pública dentro de una comprobación `external_tls` en `project.json`.
2. Exporta un desafío válido por 15 minutos: `mk challenge --plan RETIRE_PLAN_ID --project PROJECT_ID --check ci-tls --out challenge.json`.
3. Atestigua en el verificador: `mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json`.
4. Envía y retira: `mk submit --plan RETIRE_PLAN_ID --proof proof.json && mk apply --plan RETIRE_PLAN_ID`.

### mTLS en Compose gestionado

Establece `client: true` en el certificado de cliente, monta `/run/mkcert/ca.pem` en ambos servicios y configura una comprobación `tls` con `target`, `client_certificate`, `client_target`, `health_path` y `client_probe` (`{ "port": 3000, "path": "/certificates/ready" }`). Durante la rotación de CA, mkcert aplica automáticamente la fase de confianza superpuesta antes de cambiar los pares finales.

## Opciones adicionales y consejos de uso

Coloca las opciones antes de los nombres de host (p. ej., `mkcert -key-file key.pem -cert-file cert.pem example.com '*.example.com'`):

- `-cert-file FILE`, `-key-file FILE`, `-p12-file FILE`: Rutas de salida personalizadas.
- `-ecdsa`: Usar clave P-256; `-client`: Certificado de autenticación de cliente; `-pkcs12`: Generar `.p12` (contraseña `changeit`).
- `-csr CSR`: Firmar una CSR existente (máx. 1 MiB; admite SAN de tipo DNS/IP/email/URI sin contraseña).
- **S/MIME**: Pasar una dirección de correo (`mkcert name@example.com`) genera un certificado S/MIME.
- **Node.js**: Usa `--use-system-ca` en versiones de Node compatibles o `export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"`.
- **Dispositivos móviles**: Exporta `rootCA.pem` con `mkcert -export-ca -cert-file rootCA.pem`. Instala y activa la confianza total en Ajustes de iOS/iPadOS ([guía de perfil](https://support.apple.com/en-us/102400), [guía de confianza](https://support.apple.com/en-ca/102390)), o configura un ancla de confianza de depuración en Android ([Network Security Config](https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa)).
- **`CAROOT`**: Imprime la carpeta activa de la CA con `mkcert -CAROOT`; cámbiala mediante la variable de entorno `CAROOT`.

## Desarrollo y lanzamientos

Compila desde la raíz del repositorio con `go build .`. [main.go](../../main.go) pasa la versión de lanzamiento y los flujos de proceso a [internal/app](../../internal/app), que gestiona los comandos de CLI, la persistencia de estado y los flujos de despliegue.

| Paquete | Responsabilidad |
| --- | --- |
| [certificate](../../internal/certificate) | Política de certificados finales, huellas y decisiones de reutilización |
| [fileio](../../internal/fileio) | Comprobaciones de ruta de salida, bloqueos, escrituras preparadas y permisos de plataforma |
| [managed](../../internal/managed) | Modelos de proyecto y autoridad, grupos de dependencias Compose y trabajos paralelos |
| [truststore](../../internal/truststore) | Operaciones de confianza del sistema, NSS y Java |
| [verification](../../internal/verification) | Sondeos TLS y mTLS, fijación de certificados y comprobaciones HTTP de salud |

Las pruebas unitarias viven junto al código. Ejecuta los comandos siguientes desde la raíz para incluir todos los paquetes y las [comprobaciones de lanzamiento](../../tests).

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# On Linux / macOS:
go test -race -mod=readonly ./...
```

- Los artefactos de lanzamiento se compilan con `bash scripts/build-release.sh <tag> /tmp/mkcert-release` usando Go 1.27.5 ([release.yml](../../.github/workflows/release.yml)).
- La prueba de humo de lanzamiento en Linux usa el binario compilado con la demo de Compose. Verifica el despliegue inicial, interrumpe un segundo despliegue deteniendo el frontend y comprueba que `resume` active el mismo certificado preparado tras regresar el frontend.
- Al hacer push de una etiqueta de versión se ejecuta **Prepare release** en Linux, macOS y Windows y se crea un borrador de lanzamiento en GitHub; al publicarlo se activa [packages.yml](../../.github/workflows/packages.yml) para verificar las sumas de comprobación y actualizar la fórmula de Homebrew y el manifiesto de Scoop.
