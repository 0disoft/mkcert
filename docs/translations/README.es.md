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
tag=v2.2.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### Herramientas NSS de confianza para navegadores y paquetes upstream

- **NSS (`certutil`)**: `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch) o `mozilla-nss-tools` (openSUSE).
- **`FiloSottile/mkcert` upstream**: Consulta la [guía de instalación upstream](https://github.com/FiloSottile/mkcert#installation).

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
| Despliegues PEM gestionados y rotación reanudable | [`mkcert managed`](#proyectos-gestionados-v2) |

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
mkcert -check -config mkcert.json -json   # Sale con 0 si todos son reutilizables, 3 si requieren emisión/renovación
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
  mkcert -config mkcert.json # Reemite certificados finales y recarga servidores
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - Usa `mkcert -rotate-ca rollback` antes de `retire` para revertir la emisión; usa `mkcert -rotate-ca migrate` para actualizar el estado de rotación v1.
  - Añade `-require-project-ready` (y `-mtls` si aplica) en `retire` tras `-deploy-project apply` para condicionar el retiro a los endpoints de Compose y los sondeos de confianza de Node.

## Proyectos gestionados (v2)

`mkcert managed` guarda cada generación de despliegue en un directorio de estado explícito (`--state`, `--ca`, `--project`) y lo monta en solo lectura dentro de los contenedores Compose en `/run/mkcert` (`tls.crt`, `tls.key` y `ca.pem`). Usa [project schema v6](../../schema/mkcert-project-v6.schema.json).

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
# Sustituye PLAN_ID por el plan_id emitido:
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- Inspecciona el estado con `mk status --plan PLAN_ID`, continúa ejecuciones interrumpidas con `mk resume --plan PLAN_ID` o restaura la generación anterior con `mk rollback --plan PLAN_ID`.
- **Despliegues incrementales en Compose**: Los certificados sin cambios se reutilizan mediante `certificate_artifacts`; `--parallel N` (predeterminado `2`, máximo `4`) controla la concurrencia; `--group GROUP_ID` permite que `rollback` restaure un único grupo de dependencias fallido antes de ejecutar `resume`.
- **CA compartida**: Registra múltiples manifiestos contra una misma `--ca` usando distintos valores de `--project ID` (`authority.projects` rastrea cada proyecto).

### Migrar un proyecto heredado

Detén los procesos heredados que escriban certificados, haz copia de seguridad de tu estado anterior e impórtalo en un directorio de estado gestionado:

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### Rotación gestionada de CA y atestación TLS externa

```bash
mk prepare-ca
mk trust --generation next --stores system
mk export-ca --overlap --out dev-roots.pem
# Recarga los consumidores con el paquete superpuesto y después ejecuta:
mk activate-ca
mk plan
mk apply --plan DEPLOY_PLAN_ID
mk plan --operation retire
mk apply --plan RETIRE_PLAN_ID
```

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

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# En Linux / macOS:
go test -race -mod=readonly ./...
```

- Los artefactos de lanzamiento se compilan con `bash scripts/build-release.sh <tag> /tmp/mkcert-release` usando Go 1.27.5 ([release.yml](../../.github/workflows/release.yml)).
- Al hacer push de una etiqueta de versión se ejecuta **Prepare release** en Linux, macOS y Windows y se crea un borrador de lanzamiento en GitHub; al publicarlo se activa [packages.yml](../../.github/workflows/packages.yml) para verificar las sumas de comprobación y actualizar la fórmula de Homebrew y el manifiesto de Scoop.
