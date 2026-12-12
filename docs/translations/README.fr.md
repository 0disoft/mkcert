# mkcert

[English](../../README.md) | [한국어](README.ko.md) | [Español](README.es.md) | [中文](README.zh.md) | **Français** | [हिन्दी](README.hi.md)

Un outil simple pour créer des certificats de développement approuvés localement, sans aucune configuration.

Ceci est le [fork 0disoft](https://github.com/0disoft/mkcert) de [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert) ([comparaison des commits](https://github.com/0disoft/mkcert/compare/FiloSottile%3Amkcert%3Amaster...master)).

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

`mkcert -install` crée une autorité de certification (CA) locale et l'enregistre dans les magasins de confiance du système et des navigateurs. `mkcert NAME...` émet des certificats feuilles signés par cette CA sans commandes OpenSSL manuelles.

> [!WARNING]
> Ne partagez jamais `rootCA-key.pem` : toute personne qui le détient peut intercepter le trafic TLS approuvé par votre machine.

## Installation

### macOS (Homebrew)

Installe `mkcert-0disoft` aux côtés du `mkcert` d'origine avec vérification SHA-256 :

```sh
brew tap 0disoft/mkcert https://github.com/0disoft/mkcert.git
brew install 0disoft/mkcert/mkcert-0disoft
mkcert-0disoft -version
```

Votre `CAROOT` existant fonctionne tel quel. Mettez à jour avec `brew update && brew upgrade 0disoft/mkcert/mkcert-0disoft`.

### Windows (Scoop)

```powershell
scoop bucket add 0disoft https://github.com/0disoft/mkcert
scoop install 0disoft/mkcert-0disoft
mkcert-0disoft -version
```

Mettez à jour avec `scoop update && scoop update mkcert-0disoft`.

### Téléchargement direct

Téléchargez le binaire adapté à votre plateforme ainsi que `SHA256SUMS` depuis la [dernière version 0disoft](https://github.com/0disoft/mkcert/releases/latest) (première version du fork : [v0.14.0](https://github.com/0disoft/mkcert/releases/tag/v0.14.0) ; `mkcert managed` ajouté dans [v2.2.1](https://github.com/0disoft/mkcert/releases/tag/v2.2.1)) :

| Système | Suffixe de l'archive |
| --- | --- |
| macOS | `darwin-arm64` (Apple Silicon), `darwin-amd64` (Intel) |
| Linux | `linux-amd64`, `linux-arm64`, `linux-arm` |
| Windows | `windows-amd64.exe` (x64), `windows-arm64.exe` (ARM64) |

Vérifiez les sommes de contrôle avec `sha256sum` / `shasum -a 256` (ou `Get-FileHash -Algorithm SHA256` sous Windows), puis exécutez `chmod +x` sous macOS/Linux.

### Compilation depuis les sources

Nécessite **Go 1.26.0 ou version ultérieure** ([go.mod](../../go.mod)) :

```sh
tag=v2.2.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### Outils de confiance NSS des navigateurs et paquets upstream

- **NSS (`certutil`)** : `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch) ou `mozilla-nss-tools` (openSUSE).
- **`FiloSottile/mkcert` upstream** : Consultez le [guide d'installation upstream](https://github.com/FiloSottile/mkcert#installation).

## Ce qu'ajoute ce fork

| Fonctionnalité | Commandes |
| --- | --- |
| Inspecter la confiance et l'enregistrement de la CA locale | [`-status` et `-diagnose`](#inspection-et-diagnostic-de-la-confiance) |
| Diagnostiquer confiance, paires PEM et endpoints en direct | [`-diagnose -config`](#diagnostiquer-un-projet) |
| Prévisualiser et réutiliser les paires PEM valides | [`-plan`, `-ensure` et `-days`](#certificats-à-durée-de-vie-courte-et-réutilisation) |
| Manifestes déclaratifs de projet (v1–v5) | [`-config`, `-check` et `-entry`](#configurations-de-projet-v1v5) |
| Vérifications d'endpoints TLS et mTLS en direct | [`-verify-tls` et `-verify-project`](#vérification-des-endpoints-tls-et-mtls-en-direct) |
| Déploiements Docker Compose et disponibilité Node | [`-deploy-project` et `-check-project-ready`](#déploiements-docker-compose-et-disponibilité-node) |
| Approbation publique inter-machines et rotation de CA | [`-export-ca`, `-trust-ca`, `-rotate-ca`](#exporter-approuver-et-renouveler-une-ca-locale) |
| Déploiements PEM gérés et rotation reprise possible | [`mkcert managed`](#projets-gérés-v2) |

## Magasins racines pris en charge

mkcert gère les magasins système de macOS/Windows, `update-ca-trust`/`update-ca-certificates`/`trust` sous Linux, Firefox (macOS/Linux), Chrome/Chromium (sous Linux, M146+ utilise par défaut `$XDG_DATA_HOME/pki/nssdb` avec priorité à `~/.pki/nssdb`) et `cacerts` Java (lorsque `JAVA_HOME` est défini).

Définissez `TRUST_STORES` avec une liste séparée par des virgules parmi `system`, `nss`, `java` ou `none` pour cibler les magasins inspectés ou mis à jour.

## Inspection et diagnostic de la confiance

- **`-status`** : Vérification en lecture seule de la CA publique active (chemin, empreinte SHA-256, expiration) et de l'état `registered` / `trusted` par magasin (`-json` produit `schema_version: 1`).
- **`-diagnose`** : Ajoute `reason_code` (`ca_missing`, `profile_missing`, `tool_missing`, `permission_denied`, `inspection_timeout`, `trusted_elsewhere`, `trust_policy_incomplete`) et les indications `next_action` sans toucher à la clé privée.
  - Sous macOS, si `-diagnose` signale `trust_policy_incomplete`, vérifiez l'entrée du magasin puis exécutez `mkcert -install -repair-macos-trust`.

```sh
mkcert -status
TRUST_STORES=system,nss mkcert -diagnose -json
```

### Diagnostiquer un projet

```sh
mkcert -diagnose -config mkcert.json
mkcert -diagnose -config mkcert.json -entry web -live -timeout 5s -json
```

Vérifie la CA active, les magasins de confiance sélectionnés et si chaque paire PEM du projet peut être réutilisée (`-live` sonde également les endpoints dans les configurations v2–v5 ; retourne `0` une fois le diagnostic terminé, ou utilisez `-check -config` / `-verify-project` pour faire échouer les scripts en cas d'émission en attente ou d'incohérence TLS).

## Certificats à durée de vie courte et réutilisation

La durée de validité par défaut d'un certificat feuille est de 2 ans et 3 mois (plafonnée par l'expiration de la CA). Modifiez-la avec `-days N` (1–823).

- **`-ensure`** : Réutilise une paire PEM existante lorsque les SAN, le type de clé, l'usage et la CA correspondent et qu'il reste plus de 10 % (ou >30 jours) de validité ; sinon, la crée ou la renouvelle de manière atomique (`.mkcert-ensure.lock`).
- **`-plan`** : Aperçu en lecture seule de `-ensure` (`create`, `renew`, `reuse`, `failed`) sans initialiser la CA ni lire sa clé privée.

```sh
mkcert -plan -json -ecdsa -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
mkcert -ensure -json -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

## Configurations de projet (v1–v5)

Déclarez les entrées de certificats dans `mkcert.json` (les chemins sont relatifs au fichier de configuration et doivent pointer à l'intérieur de répertoires existants du projet) :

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
mkcert -check -config mkcert.json -json   # Retourne 0 si tout est réutilisable, 3 si émission/renouvellement requis
mkcert -config mkcert.json -json
mkcert -config mkcert.json -entry api-client -json
```

| Schéma | Ajouts | Fichier |
| --- | --- | --- |
| v1 | Entrées de certificat (`id`, `names`, `ecdsa`, `client`, `days`) | [v1 schema](../../schema/mkcert-project-v1.schema.json) |
| v2 | `endpoints` en direct (`address`, `server_name`) pour `-verify-project` | [v2 schema](../../schema/mkcert-project-v2.schema.json) |
| v3 | Endpoints mTLS (`client_entry`, `health_path`) | [v3 schema](../../schema/mkcert-project-v3.schema.json) |
| v4 | Correspondance de déploiement Docker Compose (`compose_file`, `compose_service`) | [v4 schema](../../schema/mkcert-project-v4.schema.json) |
| v5 | Sondes de confiance du runtime Node pour `-check-project-ready` | [v5 schema](../../schema/mkcert-project-v5.schema.json) |

Pour l'autocomplétion dans VS Code, associez `json.schemas` dans `.vscode/settings.json` au fichier de schéma correspondant.

### Vérification des endpoints TLS et mTLS en direct

- **Endpoint unique** :
  ```sh
  mkcert -verify-tls localhost:8443 -timeout 5s -config mkcert.json -entry web -json
  ```
- **Endpoints de projet (v2+)** :
  ```sh
  mkcert -verify-project -config mkcert.json -timeout 5s -json
  ```
- **Vérification mTLS et rejet des requêtes non authentifiées (v3+)** : Ajoutez `-mtls` pour présenter `client_entry` et vérifier un statut HTTP `2xx` sur `health_path` ; ajoutez `-require-client-cert` pour confirmer que TLS rejette les requêtes sans certificat client ; ajoutez `-wait` pour réessayer les connexions refusées ou certificats périmés dans le délai `-timeout`.
  ```sh
  mkcert -verify-project -config mkcert.json -entry web -mtls -require-client-cert -wait -timeout 20s -json
  ```
- **Environnements isolés (Docker / WSL / CI)** : Exportez un bundle CA ou de chevauchement et épinglez son empreinte SHA-256 via `-ca-bundle` et `-sha256` (aucun `CAROOT` ni clé privée serveur requis) :
  ```sh
  mkcert -verify-project -config mkcert.json -ca-bundle dev-roots.pem -sha256 "$MKCERT_ACTIVE_CA_SHA256" -json
  ```

### Déploiements Docker Compose et disponibilité Node

Associez les services dans un `project.json` v4 (`compose_file` + `compose_service` + `endpoints`) avec des répertoires de certificats montés en bind-mount :

```sh
mkcert -deploy-project plan -config project.json
mkcert -deploy-project apply -config project.json -timeout 15s
mkcert -deploy-project recover -config project.json -timeout 15s -json
```

`apply` valide les certificats existants, met à jour et redémarre uniquement les services modifiés, vérifie les endpoints en direct et restaure automatiquement en cas d'échec (l'état de récupération est stocké sous le `CAROOT` de base).

Pour les sondes de disponibilité Node v5 (`examples/compose-node-readiness`), exécutez :

```sh
mkcert -check-project-ready -config project.json -timeout 10s -json > readiness.json
```

## Exporter, approuver et renouveler une CA locale

- **Exporter la CA publique** (`-overlap` inclut la racine actuelle et la suivante pendant une rotation) :
  ```sh
  mkcert -export-ca -cert-file rootCA.pem
  mkcert -export-ca -overlap -cert-file dev-roots.pem -json
  ```
- **Approbation de la CA publique entre machines** (conservez `rootCA-key.pem` sur l'hôte émetteur) :
  ```sh
  mkcert -plan -trust-ca rootCA.pem -sha256 "$fingerprint" -json
  mkcert -trust-ca rootCA.pem -sha256 "$fingerprint"
  mkcert -untrust-ca "$fingerprint"
  ```
- **Rotation de CA locale sans interruption** (gardez `CAROOT` sur le répertoire d'origine et choisissez un `--next-caroot` vide) :
  ```sh
  mkcert -rotate-ca prepare -next-caroot "$next_caroot" -json
  mkcert -rotate-ca status -check-trust -json
  mkcert -rotate-ca activate
  mkcert -config mkcert.json # Réémet les certificats feuilles et recharge les serveurs
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - Utilisez `mkcert -rotate-ca rollback` avant `retire` pour annuler l'émission ; utilisez `mkcert -rotate-ca migrate` pour mettre à niveau l'état de rotation v1.
  - Ajoutez `-require-project-ready` (et `-mtls` le cas échéant) sur `retire` après `-deploy-project apply` pour conditionner le retrait aux endpoints Compose et aux sondes de confiance Node.

## Projets gérés (v2)

`mkcert managed` stocke chaque génération de déploiement dans un répertoire d'état explicite (`--state`, `--ca`, `--project`) et le monte en lecture seule dans les conteneurs Compose sous `/run/mkcert` (`tls.crt`, `tls.key` et `ca.pem`). Utilise [project schema v6](../../schema/mkcert-project-v6.schema.json).

### Essayer la démo Compose

Copiez [examples/compose-node-readiness](../../examples/compose-node-readiness) avec les ports `8443` et `8080` libres (configurez nginx sur `/run/mkcert/tls.crt` et `/run/mkcert/tls.key` ; remplacez `mkcert` par `mkcert-0disoft` en cas d'installation via Homebrew/Scoop) :

```bash
state="$HOME/.local/share/mkcert-managed-demo"
mk() { mkcert managed "$1" --state "$state" --ca dev "${@:2}"; }

mk init
mkdir -p certs
mk export-ca --out certs/rootCA.pem
docker compose up -d --no-deps frontend
mk register --config project-v6.json
mk plan
# Remplacez PLAN_ID par le plan_id renvoyé :
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- Inspectez l'état avec `mk status --plan PLAN_ID`, reprenez une exécution interrompue avec `mk resume --plan PLAN_ID` ou restaurez la génération précédente avec `mk rollback --plan PLAN_ID`.
- **Déploiements Compose incrémentiels** : Les certificats inchangés sont réutilisés via `certificate_artifacts` ; `--parallel N` (`2` par défaut, `4` max) contrôle la concurrence ; `--group GROUP_ID` permet à `rollback` de restaurer un seul groupe de dépendances en échec avant `resume`.
- **CA partagée** : Enregistrez plusieurs manifestes auprès d'une même `--ca` avec des valeurs `--project ID` distinctes (`authority.projects` suit chaque projet).

### Migrer un ancien projet

Arrêtez les processus d'écriture existants, sauvegardez votre ancien état et importez-le dans un répertoire d'état géré :

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### Rotation de CA gérée et attestation TLS externe

```bash
mk prepare-ca
mk trust --generation next --stores system
mk export-ca --overlap --out dev-roots.pem
# Rechargez les consommateurs avec le bundle de chevauchement, puis :
mk activate-ca
mk plan
mk apply --plan DEPLOY_PLAN_ID
mk plan --operation retire
mk apply --plan RETIRE_PLAN_ID
```

Pour exiger une vérification TLS signée depuis un runner CI externe ou un hôte distant avant le retrait :

1. Générez une clé Ed25519 sur le vérificateur (`mkcert managed verifier-keygen --out verifier.key`) et ajoutez sa clé publique `verifier_key` dans un contrôle `external_tls` de `project.json`.
2. Exportez un défi valable 15 minutes : `mk challenge --plan RETIRE_PLAN_ID --project PROJECT_ID --check ci-tls --out challenge.json`.
3. Attestez sur le vérificateur : `mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json`.
4. Soumettez et retirez : `mk submit --plan RETIRE_PLAN_ID --proof proof.json && mk apply --plan RETIRE_PLAN_ID`.

### mTLS avec Compose géré

Définissez `client: true` sur le certificat client, montez `/run/mkcert/ca.pem` sur les deux services et configurez un contrôle `tls` avec `target`, `client_certificate`, `client_target`, `health_path` et `client_probe` (`{ "port": 3000, "path": "/certificates/ready" }`). Lors d'une rotation de CA, mkcert passe automatiquement par une phase de confiance chevauchante avant de basculer les paires feuilles.

## Options supplémentaires et conseils d'utilisation

Placez les options avant les noms d'hôtes (par ex. `mkcert -key-file key.pem -cert-file cert.pem example.com '*.example.com'`) :

- `-cert-file FILE`, `-key-file FILE`, `-p12-file FILE` : Chemins de sortie personnalisés.
- `-ecdsa` : Utiliser une clé P-256 ; `-client` : Certificat d'authentification client ; `-pkcs12` : Générer un `.p12` (mot de passe `changeit`).
- `-csr CSR` : Signer une CSR existante (1 Mio max ; prend en charge les SAN DNS/IP/email/URI sans mot de passe).
- **S/MIME** : Passer une adresse e-mail (`mkcert name@example.com`) génère un certificat S/MIME.
- **Node.js** : Utilisez `--use-system-ca` sur les versions de Node compatibles ou `export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"`.
- **Appareils mobiles** : Exportez `rootCA.pem` avec `mkcert -export-ca -cert-file rootCA.pem`. Installez et activez la confiance totale dans les réglages iOS/iPadOS ([guide profil](https://support.apple.com/en-us/102400), [guide confiance](https://support.apple.com/en-ca/102390)), ou configurez une ancre de confiance de débogage sur Android ([Network Security Config](https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa)).
- **`CAROOT`** : Affichez le dossier CA actif via `mkcert -CAROOT` ; modifiez-le avec la variable d'environnement `CAROOT`.

## Développement et publications

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# Sous Linux / macOS :
go test -race -mod=readonly ./...
```

- Les artefacts de publication sont compilés avec `bash scripts/build-release.sh <tag> /tmp/mkcert-release` à l'aide de Go 1.27.5 ([release.yml](../../.github/workflows/release.yml)).
- Le push d'un tag de version exécute **Prepare release** sur Linux, macOS et Windows et crée un brouillon de release GitHub ; sa publication déclenche [packages.yml](../../.github/workflows/packages.yml) pour vérifier les sommes de contrôle et mettre à jour la formule Homebrew ainsi que le manifeste Scoop.
