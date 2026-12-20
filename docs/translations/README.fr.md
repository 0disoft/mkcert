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
tag=v3.13.2
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### Outils de confiance NSS des navigateurs et paquets upstream

- **NSS (`certutil`)** : `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch) ou `mozilla-nss-tools` (openSUSE).
- **`FiloSottile/mkcert` upstream** : Consultez le [guide d'installation upstream](https://github.com/FiloSottile/mkcert#installation).

### Aide des commandes et complétion shell (v3.4)

Utilisez `mkcert -help` pour obtenir un aperçu ou demandez l'aide d'une commande gérée. L'aide fonctionne sans CA initialisée.

```sh
mkcert managed renew --help
mkcert managed rollback --help
```

Exécutez la ligne correspondante dans votre shell actuel. Les scripts générés complètent les options de premier niveau, les commandes gérées et leurs options pour `mkcert` comme pour `mkcert-0disoft`. Si vous utilisez ce dernier nom, remplacez l'exécutable dans la commande.

| Shell | Activer pour cette session |
| --- | --- |
| Bash | `source <(mkcert completion bash)` |
| Zsh | `autoload -Uz compinit && compinit && source <(mkcert completion zsh)` |
| Fish | `mkcert completion fish \| source` |
| PowerShell | `mkcert completion powershell \| Out-String \| Invoke-Expression` |

Pour inspecter d'abord un script, redirigez la sortie vers un fichier, par exemple `mkcert completion bash > mkcert.bash`. Pour émettre un certificat pour un nom d'hôte nommé littéralement `completion`, utilisez `mkcert -- completion`.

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
| Déploiements PEM gérés et rotation reprise possible | [`mkcert managed`](#projets-gérés-v3) |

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
mkcert -check -config mkcert.json -json   # Exits 0 if all reusable, 3 if issuance/renewal needed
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
  mkcert -config mkcert.json # Reissue leaf certs and reload servers
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - Utilisez `mkcert -rotate-ca rollback` avant `retire` pour annuler l'émission ; utilisez `mkcert -rotate-ca migrate` pour mettre à niveau l'état de rotation v1.
  - Ajoutez `-require-project-ready` (et `-mtls` le cas échéant) sur `retire` après `-deploy-project apply` pour conditionner le retrait aux endpoints Compose et aux sondes de confiance Node.

## Projets gérés (v3)

`mkcert managed` stocke chaque génération de déploiement dans un répertoire d'état explicite (`--state`, `--ca`, `--project`) et le monte en lecture seule dans les conteneurs Compose sous `/run/mkcert` (`tls.crt`, `tls.key` et `ca.pem`). Les [manifestes v6](../../schema/mkcert-project-v6.schema.json) existants fonctionnent toujours. Les nouvelles autorités utilisent v3 par défaut. Utilisez [v7](../../schema/mkcert-project-v7.schema.json) pour plusieurs destinations de fichiers et jusqu'à un projet Compose partageant une génération.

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

Chaque répertoire de fichiers reçoit ses certificats sélectionnés et un `deployment.json` v1. Les vérifications référencent un déploiement par ID. Le champ `target` d'une vérification Compose sélectionne une liaison. Par défaut, `apply`, `resume` et `rollback` opèrent sur le projet. Désenregistrez avant de supprimer ou déplacer des destinations de fichiers actives.

Dans les [rapports v3](../../schema/mkcert-managed-report-v3.schema.json), lisez `operation` à la place de `action` et utilisez `authority.projects[ID]` même pour un seul projet. Chaque entrée possède son propre `revision` et un `pending_plan` facultatif. Des déploiements indépendants peuvent s'exécuter pendant qu'un autre projet attend approbation. Les répertoires de fichiers et projets Compose en conflit sont réservés. La rotation de CA attend les déploiements en cours. La validité du plan dépend de l'époque de la CA ainsi que de la révision et de la génération active du projet sélectionné.

### Démarrer un déploiement de fichiers (v3.9)

Exécutez dans un nouveau répertoire de projet. Passez `init` pour une autorité existante. Remplacez `PLAN_ID` par l'ID issu de `plan`. Ces étapes n'installent pas la confiance.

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

- `scaffold` valide et crée un nouveau manifeste. Il refuse d'écraser des fichiers. Le préréglage par défaut `file` écrit un projet v6 avec le certificat `api` (nom par défaut `localhost`). `multi` utilise v7 avec `local-tls` et `worker-tls`. Le préréglage v6 `compose` attend le service `web` dans `compose.yaml`. Le préréglage v6 `mtls` ajoute un certificat client et une vérification `/health` authentifiée. Les deux vérifications utilisent `127.0.0.1:8443`. Adaptez le service, les noms et le port avant d'appliquer.
- `context show` et `context clear` inspectent et suppriment les valeurs par défaut sous le répertoire de configuration utilisateur (`mkcert-0disoft/context.json`). Les valeurs par défaut s'appliquent d'un répertoire à l'autre aux commandes acceptant `--state`. Les options explicites l'emportent. Fournir à la fois `--state` et `--ca`, ou utiliser `--no-context`, contourne toutes les valeurs par défaut. Changer d'état ou de CA efface le projet enregistré. `--all`, le retrait et l'état par plan l'ignorent. `unregister` exige un projet explicite. Les cibles héritées s'affichent sur stderr.
- `resolve` lit la génération sélectionnée depuis un répertoire de déploiement approuvé, vérifie la paire PEM, l'empreinte et la signature de l'émetteur, et affiche les chemins absolus sans le contenu de la clé. Un `deployment_id` vide signifie décharger la paire. `--watch` attend le premier manifeste et diffuse les instantanés modifiés en lignes JSON. L'interrogation (1s par défaut, 100ms minimum) peut manquer des phases courtes. Un matériel invalide termine le flux avec une erreur. Voir [Node.js](../../examples/resolve/load.mjs), [Go](../../examples/resolve/main.go) et [Python](../../examples/resolve/load.py) pour un chargement ponctuel avec `mkcert` dans le PATH.

### Politiques de déploiement et rapports d'audit (v3.8)

Le [schéma 8](../../schema/mkcert-project-v8.schema.json) étend v7 sur un état v3. Pour l'activer, définissez `schema_version` à 8 et ajoutez l'un ou les deux champs ci-dessous. Ce fragment suppose les destinations `local` et `gateway` et quatre vérifications `external_tls` existantes. Utilisez v3.8 ou ultérieur pour les projets avec politiques. Les manifestes v6 et v7 existants ne nécessitent aucune modification.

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

Remplacez `PLAN_ID` par l'ID de plan renvoyé. `rollout` exige au moins deux destinations. Affectez chaque destination exactement une fois. Les étapes et leurs destinations s'exécutent dans l'ordre et chaque vérification locale configurée doit réussir. `observe` attend une durée Go positive et revérifie l'étape à la fin. `require_previous_healthy` revérifie l'étape précédente avant de poursuivre. Une destination fichier expose le candidat sous `staged` jusqu'à la validation complète du plan. Les étapes Compose font converger chaque service lié à cette destination.

Avec `rollback_stage`, une étape en échec restaure ses destinations touchées dans l'ordre inverse. Corrigez la cause et utilisez `managed resume --state STATE --ca dev --plan PLAN_ID` pour terminer la récupération et réessayer avec le même candidat. `rollback_all` annule tout le plan. Utilisez un nouveau plan après une annulation complète. La sélection manuelle `--deployment` ne peut pas outrepasser l'ordre de la politique. À partir de v3.13, conservez `rollout` pour la rotation de CA mTLS gérée et vérifiez l'ordre avec `rotation-plan`.

Une politique `approval` conditionne automatiquement le déploiement, y compris `renew --apply` et `watch --apply`. Affectez chaque vérification externe à exactement une entrée requise ou un groupe. Chaque groupe compte les signatures valides provenant de clés de vérificateur distinctes. L'exemple nécessite `primary` plus deux clés différentes dans `remote`. La sortie 4 signifie que le candidat attend une preuve. Suivez les étapes de défi, attestation, soumission et reprise ci-dessous. Le condensat signé du projet couvre les deux politiques. Toute modification du projet ou du candidat invalide l'ancienne approbation. Le retrait de CA requiert toujours une couverture en direct pour chaque certificat. Sans politique d'approbation, `--require-external-tls` continue d'exiger toutes les vérifications externes.

`history` liste les plans conservés, y compris les projets retirés. `inspect` sélectionne un plan. Dans `audit.plans`, comparez les empreintes précédente et candidate avec la phase, les résultats d'étapes, l'état des preuves et les temps d'exécution. Un candidat annulé peut ne plus être actif. La mesure des temps commence avec les opérations exécutées par v3.8 ; les anciens enregistrements omettent les valeurs inconnues. L'élagage de l'historique supprime les enregistrements d'exécution avec leur plan.

### Observation échantillonnée, approbation par lot et aperçus de récupération (v3.12)

Pour des vérifications répétées, sélectionnez le [schéma 9](../../schema/mkcert-project-v9.schema.json) et utilisez cette étape dans `rollout.stages`. Conservez `observe` de v8 pour une seule vérification à la fin. Choisissez un seul des deux champs par étape.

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

La vérification initiale du déploiement s'exécute séparément. Cet exemple échantillonne l'étape 12 fois, à partir de 5 secondes. Chaque échantillon vérifie les fichiers déployés ou l'état Compose ainsi que les sondes locales configurées. Le dernier échantillon coïncide avec la borne de durée, même pour un intervalle partiel. Un intervalle manqué compte comme un échec. Le troisième échec consécutif ou un minimum inatteignable déclenche la politique d'échec existante. La tolérance d'échecs consécutifs est nulle par défaut. Utilisez un intervalle positif ne dépassant pas la durée, avec au plus 10 000 échantillons. Une fenêtre interrompue redémarre entièrement à la reprise. Inspectez `plan.stage_runs[].observation` pour les compteurs.

```sh
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --outstanding --out-dir challenges
mkcert managed attest --challenge-dir challenges --key verifier.key --out-dir proofs
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof-dir proofs
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation resume --format table
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation rollback --format table
```

- Utilisez des répertoires dédiés par plan. Transférez les défis vers les hôtes vérificateurs et récupérez les fichiers JSON signés. Exécutez `attest` une fois par clé de vérificateur sur son propre hôte ; il ignore les défis destinés à d'autres clés. Conservez les clés privées sur les hôtes vérificateurs. Les commandes sur fichier unique restent utilisables.
- `--outstanding` réutilise les défis non expirés et exclut les vérifications déjà satisfaites. Chaque défi dure 15 minutes. Utilisez de nouveaux répertoires de sortie lors du remplacement de défis expirés. Les fichiers différents ne sont jamais écrasés. La soumission valide tout le répertoire avant d'enregistrer et accepte les doublons exacts sans les compter deux fois. Vérifiez `batch.approvals` pour les exigences restantes. Exécutez `managed resume --state STATE --ca dev --plan PLAN_ID` quand tout est prêt.
- Les aperçus de récupération s'appliquent aux plans de déploiement. Ils inspectent l'état enregistré et les artefacts locaux sans contacter de services en direct ni modifier le plan. Voir `diff.recovery` pour l'état des artefacts, les bloqueurs, l'impact d'approbation et la compensation des étapes. `--deployment ID` sélectionne une cible de déploiement manuel lorsque c'est autorisé. Une annulation complète inclut les étapes antérieures. Les vérifications en direct continuent de s'exécuter pendant l'exécution.

### Historique d'exécution (v3.10)

```sh
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20 --cursor TOKEN
mkcert managed history --state ./state --ca dev --operation rollback --limit 10
```

- Sans limite, `history` renvoie toujours toutes les correspondances. Définissez `--limit` entre 1 et 1000 et passez `audit.next_cursor` comme `TOKEN` avec les mêmes filtres. L'absence de curseur indique la dernière page. Il s'agit d'une vue en direct ; des plans mis à jour entre deux requêtes peuvent se déplacer.
- Les plans exécutés apparaissent en premier (exécution la plus récente en tête), puis les plans non exécutés par heure de création. `--since` accepte une durée positive telle que `30d` ou `24h` et exclut les plans non datés. `--operation` correspond au type de plan (`deploy`, `retire`) ou à la dernière action (`apply`, `resume`, `rollback`). `--status` correspond à une phase du plan ou au dernier résultat d'exécution (`success`, `failed`, `awaiting_external`).
- Les nouvelles exécutions utilisent un segment JSONL atomique par ID d'exécution sous `plans/PLAN_ID.json.events/`. Chaque segment est plafonné à 1 Mio. Les anciens tableaux `.json.runs` restent lisibles. Les versions antérieures ne voient pas les nouveaux événements. Le cache jetable `history-index/` est reconstruit à la demande ; une première requête après mise à niveau peut lire tous les plans conservés.
- Vérifiez `deployment_status` et `audit_status` indépendamment. Si une commande se termine avec `audit_write_failed` et un statut de déploiement `complete`, le déploiement a été validé. Vérifiez `managed status --plan PLAN_ID` avant de réessayer. Restaurez le stockage d'audit séparément. L'approbation externe utilise toujours le code de sortie 4.

### Déploiements progressifs (v3.2)

Pour un projet v7 comportant au moins deux destinations, commencez par un plan de déploiement normal. L'exemple ci-dessous prépare le consommateur de fichiers, l'annule, puis déploie les deux destinations à partir du même candidat.

```sh
mkcert managed apply --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed status --state STATE --ca dev --plan PLAN_ID
mkcert managed rollback --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment gateway
```

Lisez `plan.rollout` par ID de déploiement. Une étape réussie en phase `staged` laisse le projet réservé. Les consommateurs de fichiers doivent déjà servir la génération préparée. Utilisez `resume` sans sélecteur pour traiter toutes les cibles restantes. La dernière étape revérifie tout le projet avant validation ou approbation externe. Annuler une cible en attente d'approbation efface les preuves précédentes. Répétez une annulation de cible interrompue avant d'avancer.

Après validation, seule l'annulation complète du projet est disponible. Utilisez une application complète du projet ou une politique de déploiement déclarée pour le chevauchement de confiance mTLS. Modifier la destination Compose exige une application complète du projet. Maintenez tous les écrivains en v3.2 ou ultérieur dès que vous créez des journaux de plan progressifs.

### Migrer une autorité v2 gérée

Arrêtez les écrivains, sauvegardez l'état d'origine et terminez les plans en attente ainsi que la rotation de CA. Exécutez une fois par CA avec une racine de destination distincte et inexistante. Protégez les deux copies des clés privées.

```sh
mkcert managed upgrade --state OLD --ca dev --check
mkcert managed upgrade --state OLD --ca dev --out NEW
mkcert managed upgrade --state NEW --ca dev --verify
```

Conservez OLD à son emplacement d'origine pour les montages existants et l'enregistrement de migration. Le transfert fige OLD et préserve l'identité de la CA et l'historique des déploiements. Réessayez un transfert interrompu avec le même `--out`. Recréez les plans non appliqués. Pour revenir en arrière avant de modifier l'autorité migrée ou de démarrer un déploiement, exécutez `mkcert managed upgrade --state NEW --ca dev --revert`. Après validation des changements, continuez avec NEW. L'état v2 existant reste en mode hérité jusqu'à la migration. N'utilisez `init --compat-v2` que pour créer un état hérité.

### Valider avant d'enregistrer

```sh
mkcert managed validate --config project-v6.json
mkcert managed validate --config project-v6.json --ca dev --compose
```

Exécutez cette vérification en lecture seule avant d'initialiser une CA ou de créer un répertoire d'état. Elle utilise le `ca_id` du manifeste sauf si `--ca` précise l'ID attendu. Ajoutez `--compose` pour résoudre la configuration Compose et vérifier que les services référencés existent. Le rapport JSON inclut `validation.compose_status`. En cas d'entrée invalide, la commande quitte avec un code non nul et signale `reason_code`, `validation.field` et `validation.resource_id` lorsqu'un certificat, une cible ou une vérification est identifiable. La disponibilité TLS en direct et applicative est vérifiée lors du déploiement.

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
# Replace PLAN_ID with the emitted plan_id:
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- Inspectez l'état avec `mk status --plan PLAN_ID`, reprenez une exécution interrompue avec `mk resume --plan PLAN_ID` ou restaurez la génération précédente avec `mk rollback --plan PLAN_ID`.
- **Déploiements Compose incrémentiels** : Les certificats inchangés sont réutilisés via `certificate_artifacts`. `apply` géré ne lit la clé privée de la CA que lorsqu'il doit signer un certificat et exécute les contrôles configurés contre les services en direct avant de valider le déploiement. `--parallel N` (`2` par défaut, `4` max) contrôle la concurrence, et `--group GROUP_ID` permet à `rollback` de restaurer un seul groupe de dépendances en échec avant `resume`.
- **CA partagée** : Enregistrez plusieurs manifestes auprès d'une même `--ca` avec des valeurs `--project ID` distinctes (`authority.projects` suit chaque projet).

### Déployer vers une application locale

Pour une application s'exécutant directement sur le même hôte, attribuez au projet un répertoire `file_target` dédié relatif à son manifeste. Ce répertoire doit être vide lors de sa première attribution. Conservez-le hors du contrôle de version et donnez à l'application un accès en lecture.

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

Utilisez les commandes habituelles `register`, `plan` et `apply`. Faites lire `local-tls/deployment.json` par l'application comme un instantané unique et utilisez une seule génération pour les deux chemins PEM. La version de schéma est `1`. En état `staged` ou `reverting`, chargez `staged` afin que les contrôles en direct voient le candidat. En état `active`, utilisez `active`. Une génération sélectionnée `null` signifie qu'il n'y a aucune paire gérée à charger. Rechargez lorsque le `deployment_id` sélectionné change. Résolvez `certificates.api.cert_file`, `certificates.api.key_file` et `ca_file` relativement à `local-tls`. Le fichier CA contient le certificat public de l'émetteur.

La vérification facultative `host` interroge `http://127.0.0.1:8080/ready`. Faites effectuer à l'application sa propre requête HTTPS et renvoyer HTTP 200 avec `{"status":"ready","peer_leaf_sha256":"<observed SHA-256 fingerprint>"}`. mkcert compare l'empreinte au certificat émis. Chaque vérification `host` requiert aussi une vérification TLS pour le même certificat.

`resume` conserve l'ID de déploiement préparé. `rollback` ramène le manifeste à la génération vérifiée précédente, ou à `inactive` après annulation du premier déploiement. Le désenregistrement désactive le manifeste une fois les consommateurs de fichiers retirés. Les générations exportées restent dans le répertoire cible pour les consommateurs de fichiers et le rollback.

### Vérifier et appliquer les renouvellements de certificats

```sh
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --check
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --apply
```

`--check` indique l'action, la raison, l'expiration actuelle et la fenêtre de renouvellement de chaque certificat dans `renewal.certificates`. Il n'a besoin que du certificat public de la CA. Le code de sortie `0` signifie que chaque certificat peut être réutilisé, `3` qu'un ou plusieurs nécessitent une émission et `1` que la vérification a été bloquée ou a échoué. Omettez `--project` lorsque la CA n'a qu'un seul projet enregistré.

Exécutez `--apply` directement depuis un planificateur ou une tâche CI pour une passe de renouvellement. Un projet dont les certificats sont réutilisables n'a besoin d'aucun nouveau plan, artefact ni appel Compose. Lorsqu'une émission est nécessaire, la commande renvoie l'ID du plan de déploiement normal et l'applique, y compris la publication des fichiers et les vérifications en direct lorsqu'elles sont configurées. Utilisez `managed resume --plan ID` ou `managed rollback --plan ID` pour un plan en attente. Lorsqu'une rotation de CA est en cours, le rapport inclut `renewal.rotation_ca_sha256`. Utilisez le workflow de déploiement habituel pour les changements de configuration seuls et la rotation de CA.

Pour une CA partagée, ajoutez `--all` pour signaler ou renouveler chaque projet enregistré :

```sh
mkcert managed renew --state STATE --ca dev --all --check --parallel 2
mkcert managed renew --state STATE --ca dev --all --apply
```

`renewal.projects` liste les résultats par ordre d'ID de projet, avec les décisions de certificat de chaque projet et l'ID du plan le cas échéant. La vérification en lecture seule évalue tous les projets avec jusqu'à `--parallel` analyses simultanées. Toute erreur prévaut sur le code de sortie `3`. `apply` traite un projet à la fois et s'arrête au premier échec ou à la première approbation en attente. Les projets terminés restent validés et les suivants sont marqués `not_run`. Résolvez un plan en attente avec `resume` ou `rollback`, puis relancez le lot pour réévaluer l'état actuel.

Ajoutez `--require-external-tls` à `renew --apply` pour exiger une approbation sur chaque déploiement créé par cette exécution. Un projet nécessitant un renouvellement doit disposer d'une vérification `external_tls` pour ce mode. Le code de sortie `4` identifie le plan en attente.

### Surveiller les fenêtres de renouvellement et déploiements (v3.7)

```sh
mkcert managed watch --state STATE --ca dev --all --live --once
mkcert managed watch --state STATE --ca dev --project app --events jsonl
mkcert managed watch --state STATE --ca dev --all --parallel 2 --apply
```

`watch` s'exécute au premier plan sur un état v3. Commencez par la première commande pour inspecter une fois. Seul `--apply` active l'émission et le déploiement, y compris la première émission. `--all` inclut les projets nouvellement enregistrés. Pour restreindre la portée, sélectionnez `--project ID` ou omettez les deux sélecteurs pour une autorité à projet unique. Arrêtez avec Ctrl+C. Relancez la commande après un redémarrage pour réévaluer immédiatement.

- Les projets s'exécutent indépendamment avec jusqu'à `--parallel` travailleurs (2 par défaut, plage 1–4). Watch se réveille à la fenêtre de renouvellement la plus proche ou au prochain sondage (`--interval 5m`, minimum 1s). Les échecs réessaient avec un recul exponentiel de 1s jusqu'au minimum entre 5 minutes et l'intervalle. La rotation de CA bloque le renouvellement.
- `--live` vérifie également les générations de fichiers validées, la configuration et disponibilité des conteneurs Compose, ainsi que les vérifications TLS/mTLS locales configurées par rapport aux empreintes feuilles enregistrées. La dérive seule ne déclenche jamais de redéploiement. Résolvez les plans interrompus séparément. Les déploiements en attente ignorent les vérifications de génération active.
- Ajoutez `--require-external-tls` à `--apply` pour exiger une preuve externe pour les nouveaux déploiements. Watch n'approuve ni ne reprend jamais les plans en attente. `approval.overdue` signale les vérifications non résolues après `--approval-timeout` (24h par défaut depuis la dernière mise à jour du fichier de plan). Inspectez avec `managed doctor` et utilisez le workflow normal de défi, soumission et reprise.
- La sortie standard suit le [schéma d'événements JSON Lines](../../schema/mkcert-managed-watch-v1.schema.json). Les observations inchangées sont supprimées au sein de chaque processus. Utilisez `--once` pour l'intégration continue. La priorité des codes de sortie est : échec ou dérive (1), approbation en attente y compris prêt à reprendre (4), émission nécessaire ou expirant bientôt (3), puis succès (0).

### Surveillance persistante et services utilisateur (v3.11)

```sh
mkcert managed watch --state STATE --ca dev --all --persist --once
mkcert managed events --state STATE --ca dev --project app --since 24h
mkcert managed events --state STATE --ca dev --cursor 42 --follow
```

- `--persist` enregistre les points de contrôle du projet et l'historique d'événements JSONL dans `watch.json` sous l'autorité avant d'afficher. Chaque événement possède un `event_id` et un `sequence` croissant au sein de cette autorité. Un redémarrage revérifie immédiatement les certificats et l'état actuels. Des points de contrôle correspondants restaurent la suppression des doublons et le compteur d'échecs utilisé pour les réessais. Une vérification `--once` inchangée peut ne rien afficher tout en conservant son code de sortie.
- Chaque consommateur enregistre sa dernière séquence traitée et la passe comme `--cursor` exclusif (remplacez 42 ci-dessus). `--follow` interroge chaque seconde. La rétention est de sept jours, au maximum 4 096 événements et 8 Mio points de contrôle inclus. Les anciens enregistrements sont élagués à l'écriture. Un curseur expiré renvoie une erreur ; omettez-le pour rejouer l'historique disponible. Les filtres de projet excluent les événements globaux de l'autorité.
- Le planificateur étale les vérifications périodiques jusqu'à 5 % (maximum 30s) avant leurs échéances. Il actualise le registre au moins toutes les cinq minutes ou selon l'intervalle configuré s'il est plus court. La publication vérifie toujours les révisions actuelles et les réservations de ressources. Un seul observateur continu ou persistant s'exécute par autorité.

```sh
mkcert managed service install --state STATE --ca dev --all --dry-run
mkcert managed service install --state STATE --ca dev --all
mkcert managed service status --state STATE --ca dev
mkcert managed service uninstall --state STATE --ca dev
```

Installez depuis un emplacement binaire stable. Le service utilisateur démarre immédiatement et à la connexion via le Planificateur de tâches Windows, un LaunchAgent macOS ou systemd Linux en mode utilisateur. Il fige des chemins absolus, ignore le contexte enregistré à l'exécution et persiste toujours les événements. Utilisez `--project ID` au lieu de `--all` pour surveiller un seul projet. Prévisualisez avec `--dry-run` avant d'installer. **Seul l'ajout de `--apply` à `install` active l'émission et le déploiement automatiques.** Arrêtez d'abord les observateurs au premier plan. Pour modifier les réglages ou déplacer le binaire, désinstallez puis réinstallez. La suppression laisse intacts la CA, les certificats et l'historique d'événements.

### Renouveler des projets indépendants en parallèle (v3.1)

Utilisez `--all --independent` sur un état v3 pour poursuivre au-delà des échecs individuels et attentes d'approbation. Chaque projet est validé séparément. `--parallel` limite les projets simultanés (2 par défaut, plage 1–4). La rotation de CA bloque toujours le renouvellement.

```sh
mkcert managed renew --state STATE --ca dev --all --independent --apply --parallel 2 --require-external-tls
mkcert managed renew --state STATE --ca dev --all --independent --check
mkcert managed renew --state STATE --ca dev --all --independent --resume-ready
```

Lisez chaque ligne `renewal.projects[]` pour obtenir `project_id`, `plan_id` et `approval.outstanding_checks`. Pour chaque vérification en attente, exécutez les étapes de défi, attestation et soumission ci-dessous. Répéter `apply` conserve les plans en attente. `check` signale `approval.ready` sans promouvoir les certificats préparés.

`--resume-ready` prend en compte **tous** les déploiements déjà en attente de vérification externe sous la CA, y compris les plans démarrés individuellement. Il ne démarre aucun nouveau plan, revalide les preuves et contrôles locaux et utilise les options de chaque plan enregistré. Utilisez `resume --plan ID` pour limiter la portée à un seul plan. Résolvez séparément les déploiements interrompus via `resume` ou `rollback`.

Utilisez `summary` pour les compteurs. `ready_to_resume` est un sous-ensemble de `awaiting_external`. La priorité des codes de sortie est : échec (1), approbation en attente (4), émission nécessaire lors du contrôle (3), puis succès (0). Un succès partiel n'annule jamais les autres projets.

### Désenregistrer un projet et élaguer les déploiements

Supprimez les conteneurs Compose du projet ou retirez ses consommateurs de fichiers avant de le désenregistrer. Pour un projet déployé uniquement en fichiers ou un ancien déploiement Compose sans enregistrement de moteur Docker, utilisez `--confirm-inactive` après avoir retiré ses consommateurs. Les conteneurs Compose actifs ou arrêtés, les montages bind sur le moteur inspecté, les plans en attente et la rotation de CA peuvent bloquer le désenregistrement.

```sh
mkcert managed unregister --state STATE --ca dev --project PROJECT_ID
mkcert managed prune --state STATE --ca dev
mkcert managed prune --state STATE --ca dev --apply
```

`prune` prévisualise le sort de chaque artefact. `--apply` supprime les artefacts Compose éligibles après actualisation de l'inventaire des montages. Les déploiements actifs, répertoires PEM réutilisés, plans reprenables et artefacts de rollback restent disponibles. Les déploiements uniquement par fichiers et artefacts sans moteur Docker enregistré correspondant restent en place. Conservez les fichiers Compose gérés dans le cycle de vie du moteur enregistré et terminez toute modification manuelle de conteneur avant le nettoyage. Les plans historiques restent accessibles via `status --plan`.

### Prévisualiser et diagnostiquer les projets gérés (v3.6)

```sh
mkcert managed diff --state STATE --ca dev --project app --format table
mkcert managed doctor --state STATE --ca dev --all --format summary
mkcert managed status --state STATE --ca dev --project app --deployment local --format json
```

Sur état v3, `diff`, `doctor` et `status` acceptent `--format json|table|summary`. JSON reste la valeur par défaut. Utilisez le [schéma de rapport v3](../../schema/mkcert-managed-report-v3.schema.json) pour l'automatisation. Ces inspections n'émettent pas de certificats, n'enregistrent pas de plans et ne démarrent pas de services. Elles prennent des verrous d'autorité, donc une inspection longue peut retarder des écritures.

- `diff` prévisualise une application complète de la configuration enregistrée. Sélectionnez un projet, ou omettez l'ID pour une CA à projet unique. Ajoutez `--require-external-tls` pour prévisualiser un plan soumis à approbation. `--deployment ID` filtre les lignes et compteurs de destination. Les décisions de certificat et la portée d'approbation restent globales au projet. Une application complète publie une nouvelle génération de fichiers même lorsque tous les certificats sont réutilisables. Compose `converge` liste les services sélectionnés pour Compose up ; Docker décide quels conteneurs remplacer. `detach` laisse les anciens services en fonctionnement. Lorsque les informations Compose sont indisponibles, vérifiez `diff.unknown` avant de continuer, même avec un code de sortie 0.
- `doctor` vérifie la CA publique, les emplacements de confiance enregistrés, l'enregistrement, les décisions de certificat, les artefacts sauvegardés, les générations de fichiers publiées, la configuration Compose et la disponibilité des conteneurs, ainsi que les plans en attente y compris les preuves externes. Utilisez `--all` ou `--project ID`. Les déploiements en attente signalent leur état de récupération ou d'approbation séparément des décisions normales de renouvellement. Chaque problème fournit un tableau d'arguments `next_command` à examiner. Sortie 0 signifie aucun problème détecté ; sortie 1 avec `action_required` signifie examiner les constats. Cela ne teste ni les endpoints TLS en direct ni la disponibilité de la clé de signature.
- `status` accepte `--project ID` et/ou `--deployment ID` pour filtrer les destinations actives. Interrogez séparément un plan enregistré via `--plan ID`. Pour les manifestes v6, l'ID de destination par défaut est `default`.

### État géré et historique (v3.5)

Le renouvellement indépendant lit l'instantané de chaque projet sous son verrou de projet. La publication revérifie le dernier index, n'écrit que les instantanés modifiés et remplace atomiquement l'index. L'état v3 existant fonctionne sans migration. Les rapports complets incluent toujours chaque projet.

```sh
mkcert managed prune --state STATE --ca dev --history
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d --apply
```

Toute option d'historique sélectionne uniquement les instantanés v3 et plans enregistrés. Prévisualisez d'abord. Consultez `prune.history` pour les ID, tailles et motifs, ainsi que `prune.reclaimable_bytes` pour la taille totale estimée des fichiers lorsqu'il existe des entrées éligibles. Avec `--apply`, les plans supprimés ne peuvent plus être interrogés via `status --plan`. Les artefacts de déploiement sont gérés séparément par `prune` simple.

`--history` seul sélectionne tous les enregistrements non protégés. `--keep-generations N` conserve les N fichiers les plus récents par projet séparément pour les plans et les instantanés, en incluant les enregistrements protégés. Les plans multi-projets forment un groupe distinct. `--older-than` utilise la date de modification du fichier et accepte des jours entiers (24 heures chacun) ou des durées Go comme `12h`. Lorsqu'ils sont combinés, les deux filtres doivent autoriser la suppression. Les instantanés actifs, plans en attente et actuels, chaînes de rollback et plans nécessaires à la vérification des montages Compose restent protégés. Le nettoyage prend le verrou exclusif d'autorité.

### Migrer un ancien projet

Arrêtez les processus d'écriture existants, sauvegardez votre ancien état et importez-le dans un répertoire d'état géré :

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### Exiger une preuve TLS externe avant la fin du déploiement

Enregistrez une ou plusieurs vérifications `external_tls` avec leurs valeurs `verifier_key` Ed25519 inscrites. Utilisez `--require-external-tls` lors de la planification du déploiement. L'application initiale bascule les services vers le candidat, exécute les vérifications locales configurées et quitte avec le statut `4` et la phase `awaiting_external`.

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

Soumettez une preuve récente pour chaque vérification externe. Chaque défi est valable 15 minutes et lie le plan de déploiement, la génération préparée et l'empreinte feuille. `resume` vérifie les preuves et revérifie la santé locale du déploiement avant de marquer la génération comme active. Pendant l'attente, `managed rollback --plan PLAN_ID` peut restaurer la génération précédente. Pour les plans v3, utilisez v3 sur les deux hôtes. Les défis signés lient également l'époque de la CA, la révision du projet et l'ID de déploiement.

### Rotation de CA reprise possible (v3.13)

```sh
mkcert managed rotation-plan --state STATE --ca dev --format table
mkcert managed rotate --state STATE --ca dev --apply
mkcert managed rotate --state STATE --ca dev --resume
mkcert managed rotate --state STATE --ca dev --resume --confirm-retire ROTATION_ID
```

1. Utilisez `rotation-plan` sur un état v3 pour inspecter la couverture, les dépendances, les plans en attente et les emplacements de confiance enregistrés. Les bloqueurs renvoient la sortie 1. La santé future des endpoints et les approbations externes sont listées séparément sous `rotation_plan.unconfirmed`.
2. Démarrez une fois avec `--apply`. L'autorité enregistre l'ID de rotation et les ID de plans de projet dans `rotation-run.json`. La commande prépare la CA suivante, vérifie la confiance, l'active et migre les projets dans l'ordre. Si elle s'arrête à `trust`, vérifiez la nouvelle racine publique aux emplacements enregistrés. Utilisez `managed trust --generation next` avec les magasins prévus ou distribuez le bundle public de chevauchement comme décrit ci-dessous. Le workflow n'installe pas automatiquement la confiance au niveau de l'OS.
3. Après une interruption, corrigez le problème signalé et utilisez `--resume`. La sortie 4 exige des preuves externes pour le `plan_id` renvoyé. Utilisez les commandes `challenge`, `attest` et `submit` ci-dessus, puis reprenez. Conservez l'ensemble d'enregistrements inchangé. Examinez `rotation.recovery` et utilisez `managed diff --plan PLAN_ID --operation rollback` pour la récupération du déploiement. Une annulation complète de politique exige un nouveau plan, créé lors de la reprise de rotation suivante.
4. **Arrêtez-vous à `awaiting_confirmation` et vérifiez que tous les consommateurs ont migré.** Remplacez `ROTATION_ID` par `rotation.rotation_id` pour autoriser le retrait. La confirmation persiste entre les réessais. La commande redéploie les bundles mTLS gérés avec la nouvelle racine seule, puis exécute les vérifications de retrait existantes et supprime l'ancienne confiance possédée. Un plan de retrait peut exiger de nouvelles preuves externes. Vérifiez que `rotation.phase` vaut `complete`.

Avec un déploiement déclaré, Compose charge d'abord les deux racines avec les feuilles précédentes. Les sondes TLS et client doivent réussir avant que les nouvelles feuilles n'avancent dans l'ordre de la politique. Placez toute destination fichier exportant le même certificat mTLS après la destination Compose. Les fichiers sans rapport gardent leur ordre d'étape. Le chevauchement de confiance préserve la compatibilité des certificats pendant la bascule. Les redémarrages de conteneurs peuvent encore interrompre des connexions. Maintenez tous les écrivains en v3.13 ou plus récent pendant ce workflow. Les commandes CA individuelles ci-dessous restent disponibles pour des rotations manuelles.

### Rotation de CA gérée et attestation TLS externe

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

Après `activate-ca`, v3.2 peut remplacer les étapes de déploiement par projet ci-dessus par un lot de rotation. Exécutez-les avant de planifier le retrait.

```bash
mk renew --all --independent --rotation --check
mk renew --all --independent --rotation --apply --parallel 2
```

`check` quitte avec le code 3 lorsqu'une émission est nécessaire. Répéter `apply` vérifie les artefacts déjà migrés sans les redéployer. Ajoutez `--require-external-tls` à `apply` pour conditionner chaque nouveau déploiement. Après soumission des preuves, utilisez `mk renew --all --independent --rotation --resume-ready`. Le retrait reste un plan distinct avec ses propres preuves.

Avec une CA partagée, le retrait vérifie jusqu'à `--parallel` projets à la fois (1–4, 2 par défaut) et rapporte les résultats par ordre d'ID de projet sous `project_checks`. Il revérifie la configuration et les preuves après les contrôles en direct et supprime séquentiellement les entrées de confiance.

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

Compilez depuis la racine du dépôt avec `go build .`. [main.go](../../main.go) transmet la version de publication et les flux du processus à [internal/app](../../internal/app), qui gère les commandes CLI, la persistance de l'état et les workflows de déploiement.

| Paquet | Responsabilité |
| --- | --- |
| [certificate](../../internal/certificate) | Politique de certificats feuilles, empreintes et décisions de réutilisation |
| [fileio](../../internal/fileio) | Vérifications des chemins de sortie, verrous, écritures préparées et permissions plateforme |
| [managed](../../internal/managed) | Modèles de projet et d'autorité, groupes de dépendances Compose et tâches parallèles |
| [truststore](../../internal/truststore) | Opérations de confiance système, NSS et Java |
| [verification](../../internal/verification) | Sondes TLS et mTLS, épinglage de certificats et vérifications HTTP de santé |

Les tests unitaires se trouvent à côté du code. Exécutez les commandes ci-dessous depuis la racine pour inclure tous les paquets et les [vérifications de publication](../../tests).

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# On Linux / macOS:
go test -race -mod=readonly ./...
```

- Les artefacts de publication sont compilés avec `bash scripts/build-release.sh <tag> /tmp/mkcert-release` à l'aide de Go 1.27.5 ([release.yml](../../.github/workflows/release.yml)).
- Le test de fumée Linux utilise le binaire compilé avec la démo Compose. Il vérifie le déploiement initial, interrompt un second déploiement en arrêtant le frontend et vérifie que `resume` active le même certificat préparé après le retour du frontend.
- Le push d'un tag de version exécute **Prepare release** sur Linux, macOS et Windows et crée un brouillon de release GitHub ; sa publication déclenche [packages.yml](../../.github/workflows/packages.yml) pour vérifier les sommes de contrôle et mettre à jour la formule Homebrew ainsi que le manifeste Scoop.
