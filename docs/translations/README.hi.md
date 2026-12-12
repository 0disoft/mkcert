# mkcert

[English](../../README.md) | [한국어](README.ko.md) | [Español](README.es.md) | [中文](README.zh.md) | [Français](README.fr.md) | **हिन्दी**

बिना किसी कॉन्फ़िगरेशन के लोकल रूप से विश्वसनीय डेवलपमेंट प्रमाणपत्र बनाने का एक सरल टूल।

यह [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert) का [0disoft फ़ॉर्क](https://github.com/0disoft/mkcert) है ([कमिट तुलना](https://github.com/0disoft/mkcert/compare/FiloSottile%3Amkcert%3Amaster...master))।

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

`mkcert -install` एक लोकल CA बनाता है और उसे आपके सिस्टम व ब्राउज़र ट्रस्ट स्टोर में इंस्टॉल करता है। `mkcert NAME...` बिना मैन्युअल OpenSSL कमांड चलाए उस CA द्वारा हस्ताक्षरित लीफ़ प्रमाणपत्र जारी करता है।

> [!WARNING]
> `rootCA-key.pem` को कभी साझा न करें—जिसके पास यह कुंजी होगी वह आपकी मशीन द्वारा विश्वसनीय TLS ट्रैफ़िक को इंटरसेप्ट कर सकता है।

## इंस्टॉलेशन

### macOS (Homebrew)

SHA-256 सत्यापन के साथ अपस्ट्रीम `mkcert` के समानांतर `mkcert-0disoft` इंस्टॉल करता है:

```sh
brew tap 0disoft/mkcert https://github.com/0disoft/mkcert.git
brew install 0disoft/mkcert/mkcert-0disoft
mkcert-0disoft -version
```

आपका मौजूदा `CAROOT` वैसे ही काम करता है। अपग्रेड के लिए `brew update && brew upgrade 0disoft/mkcert/mkcert-0disoft` चलाएं।

### Windows (Scoop)

```powershell
scoop bucket add 0disoft https://github.com/0disoft/mkcert
scoop install 0disoft/mkcert-0disoft
mkcert-0disoft -version
```

अपग्रेड के लिए `scoop update && scoop update mkcert-0disoft` चलाएं।

### सीधा डाउनलोड

[नवीनतम 0disoft रिलीज़](https://github.com/0disoft/mkcert/releases/latest) से अपने प्लेटफ़ॉर्म की बाइनरी और `SHA256SUMS` डाउनलोड करें (पहली फ़ॉर्क रिलीज़: [v0.14.0](https://github.com/0disoft/mkcert/releases/tag/v0.14.0); `mkcert managed` [v2.2.1](https://github.com/0disoft/mkcert/releases/tag/v2.2.1) में शामिल हुआ):

| सिस्टम | एसेट प्रत्यय |
| --- | --- |
| macOS | `darwin-arm64` (Apple Silicon), `darwin-amd64` (Intel) |
| Linux | `linux-amd64`, `linux-arm64`, `linux-arm` |
| Windows | `windows-amd64.exe` (x64), `windows-arm64.exe` (ARM64) |

`sha256sum` / `shasum -a 256` (या Windows पर `Get-FileHash -Algorithm SHA256`) से चेकसम सत्यापित करें, फिर macOS/Linux पर `chmod +x` चलाएं।

### स्रोत से बिल्ड करें

**Go 1.26.0 या नया संस्करण** आवश्यक है ([go.mod](../../go.mod)):

```sh
tag=v2.2.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### ब्राउज़र NSS ट्रस्ट टूल और अपस्ट्रीम पैकेज

- **NSS (`certutil`)**: `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch), या `mozilla-nss-tools` (openSUSE)।
- **अपस्ट्रीम `FiloSottile/mkcert`**: [अपस्ट्रीम इंस्टॉलेशन गाइड](https://github.com/FiloSottile/mkcert#installation) देखें।

## यह फ़ॉर्क क्या जोड़ता है

| क्षमता | कमांड |
| --- | --- |
| लोकल CA ट्रस्ट और पंजीकरण जांच | [`-status` और `-diagnose`](#ट्रस्ट-की-जांच-और-निदान) |
| ट्रस्ट, PEM जोड़े और लाइव एंडपॉइंट निदान | [`-diagnose -config`](#प्रोजेक्ट-का-निदान) |
| मान्य PEM जोड़ों का पूर्वावलोकन और दोबारा उपयोग | [`-plan`, `-ensure`, और `-days`](#अल्पकालिक-प्रमाणपत्र-और-दोबारा-उपयोग) |
| डिक्लेरेटिव प्रोजेक्ट मैनिफ़ेस्ट (v1–v5) | [`-config`, `-check`, और `-entry`](#प्रोजेक्ट-कॉन्फ़िगरेशन-v1v5) |
| लाइव TLS और mTLS एंडपॉइंट जांच | [`-verify-tls` और `-verify-project`](#लाइव-tls-और-mtls-एंडपॉइंट-की-जांच) |
| Docker Compose रोलआउट और Node रेडीनेस | [`-deploy-project` और `-check-project-ready`](#docker-compose-रोलआउट-और-node-रेडीनेस) |
| क्रॉस-मशीन पब्लिक CA ट्रस्ट और CA रोटेशन | [`-export-ca`, `-trust-ca`, `-rotate-ca`](#लोकल-ca-एक्सपोर्ट-ट्रस्ट-और-रोटेशन) |
| मैनेज्ड PEM डिप्लॉयमेंट और रिज्यूम करने योग्य रोटेशन | [`mkcert managed`](#मैनेज्ड-प्रोजेक्ट-v2) |

## समर्थित रूट स्टोर

mkcert macOS/Windows सिस्टम स्टोर, Linux `update-ca-trust`/`update-ca-certificates`/`trust`, Firefox (macOS/Linux), Chrome/Chromium (Linux पर M146+ डिफ़ॉल्ट रूप से `$XDG_DATA_HOME/pki/nssdb` उपयोग करता है, जिसमें `~/.pki/nssdb` को प्राथमिकता मिलती है) और Java `cacerts` (जब `JAVA_HOME` सेट हो) को प्रबंधित करता है।

किन स्टोर को जांचा या अपडेट किया जाए यह सीमित करने के लिए `TRUST_STORES` को `system`, `nss`, `java`, या `none` की अल्पविराम-पृथक सूची पर सेट करें।

## ट्रस्ट की जांच और निदान

- **`-status`**: सक्रिय पब्लिक CA (पथ, SHA-256 फ़िंगरप्रिंट, समाप्ति तिथि) और प्रति-स्टोर `registered` / `trusted` स्थिति की रीड-ओनली जांच (`-json` `schema_version: 1` आउटपुट देता है)।
- **`-diagnose`**: प्राइवेट कुंजी को छुए बिना `reason_code` (`ca_missing`, `profile_missing`, `tool_missing`, `permission_denied`, `inspection_timeout`, `trusted_elsewhere`, `trust_policy_incomplete`) और `next_action` संकेत जोड़ता है।
  - macOS पर, यदि `-diagnose` `trust_policy_incomplete` रिपोर्ट करता है, तो स्टोर प्रविष्टि जांचें और `mkcert -install -repair-macos-trust` चलाएं।

```sh
mkcert -status
TRUST_STORES=system,nss mkcert -diagnose -json
```

### प्रोजेक्ट का निदान

```sh
mkcert -diagnose -config mkcert.json
mkcert -diagnose -config mkcert.json -entry web -live -timeout 5s -json
```

सक्रिय CA, चयनित ट्रस्ट स्टोर और यह जांचता है कि प्रत्येक प्रोजेक्ट PEM जोड़ा दोबारा उपयोग किया जा सकता है या नहीं (`-live` v2–v5 कॉन्फ़िग में एंडपॉइंट भी प्रोब करता है; निदान पूरा होने पर एग्जिट कोड `0` देता है, या लंबित जारी करने या TLS असंगति पर स्क्रिप्ट विफल करने के लिए `-check -config` / `-verify-project` उपयोग करें)।

## अल्पकालिक प्रमाणपत्र और दोबारा उपयोग

डिफ़ॉल्ट लीफ़ प्रमाणपत्र की अवधि 2 वर्ष और 3 महीने होती है (CA की समाप्ति अवधि द्वारा सीमित)। इसे `-days N` (1–823) से बदलें।

- **`-ensure`**: यदि SAN, कुंजी प्रकार, उपयोग और CA मेल खाते हैं और 10% (या >30 दिन) से अधिक अवधि शेष है तो मौजूदा PEM जोड़े को दोबारा उपयोग करता है; अन्यथा इसे एटॉमिक रूप से बनाता या नवीनीकृत करता है (`.mkcert-ensure.lock`)।
- **`-plan`**: CA को इनिशियलाइज़ किए या उसकी प्राइवेट कुंजी पढ़े बिना `-ensure` का रीड-ओनली पूर्वावलोकन (`create`, `renew`, `reuse`, `failed`) दिखाता है।

```sh
mkcert -plan -json -ecdsa -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
mkcert -ensure -json -days 7 -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1
```

## प्रोजेक्ट कॉन्फ़िगरेशन (v1–v5)

प्रमाणपत्र प्रविष्टियों को `mkcert.json` में सहेजें (पथ कॉन्फ़िग फ़ाइल के सापेक्ष होते हैं और मौजूदा प्रोजेक्ट निर्देशिकाओं के अंदर होने चाहिए):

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
mkcert -check -config mkcert.json -json   # सभी पुन: प्रयोज्य हों तो 0, जारी/नवीनीकरण आवश्यक हो तो 3 लौटाता है
mkcert -config mkcert.json -json
mkcert -config mkcert.json -entry api-client -json
```

| स्कीमा | अतिरिक्त सुविधाएं | फ़ाइल |
| --- | --- | --- |
| v1 | प्रमाणपत्र प्रविष्टियां (`id`, `names`, `ecdsa`, `client`, `days`) | [v1 schema](../../schema/mkcert-project-v1.schema.json) |
| v2 | `-verify-project` के लिए लाइव `endpoints` (`address`, `server_name`) | [v2 schema](../../schema/mkcert-project-v2.schema.json) |
| v3 | mTLS एंडपॉइंट (`client_entry`, `health_path`) | [v3 schema](../../schema/mkcert-project-v3.schema.json) |
| v4 | Docker Compose रोलआउट मैपिंग (`compose_file`, `compose_service`) | [v4 schema](../../schema/mkcert-project-v4.schema.json) |
| v5 | `-check-project-ready` के लिए Node रनटाइम ट्रस्ट प्रोब | [v5 schema](../../schema/mkcert-project-v5.schema.json) |

VS Code में ऑटोकंप्लीशन के लिए `.vscode/settings.json` में `json.schemas` को संबंधित स्कीमा फ़ाइल से मैप करें।

### लाइव TLS और mTLS एंडपॉइंट की जांच

- **एकल एंडपॉइंट**:
  ```sh
  mkcert -verify-tls localhost:8443 -timeout 5s -config mkcert.json -entry web -json
  ```
- **प्रोजेक्ट एंडपॉइंट (v2+)**:
  ```sh
  mkcert -verify-project -config mkcert.json -timeout 5s -json
  ```
- **mTLS और अनधिकृत अस्वीकृति जांच (v3+)**: `client_entry` प्रस्तुत करने और `health_path` पर HTTP `2xx` सत्यापित करने के लिए `-mtls` जोड़ें; यह जांचने के लिए कि TLS बिना क्लाइंट प्रमाणपत्र के अनुरोध अस्वीकार करता है `-require-client-cert` जोड़ें; `-timeout` के भीतर अस्वीकृत कनेक्शन या पुराने लीफ़ प्रमाणपत्रों को फिर से जांचने के लिए `-wait` जोड़ें।
  ```sh
  mkcert -verify-project -config mkcert.json -entry web -mtls -require-client-cert -wait -timeout 20s -json
  ```
- **आइसोलेटेड वातावरण (Docker / WSL / CI)**: ओवरलैप/CA बंडल एक्सपोर्ट करें और `-ca-bundle` व `-sha256` के माध्यम से उसका SHA-256 फ़िंगरप्रिंट पिन करें (`CAROOT` या सर्वर प्राइवेट कुंजी की आवश्यकता नहीं):
  ```sh
  mkcert -verify-project -config mkcert.json -ca-bundle dev-roots.pem -sha256 "$MKCERT_ACTIVE_CA_SHA256" -json
  ```

### Docker Compose रोलआउट और Node रेडीनेस

बाइंड-माउंट की गई प्रमाणपत्र निर्देशिकाओं के साथ v4 `project.json` (`compose_file` + `compose_service` + `endpoints`) में सेवाओं को मैप करें:

```sh
mkcert -deploy-project plan -config project.json
mkcert -deploy-project apply -config project.json -timeout 15s
mkcert -deploy-project recover -config project.json -timeout 15s -json
```

`apply` मौजूदा प्रमाणपत्रों को सत्यापित करता है, केवल बदले हुए सेवाओं को अपडेट व रीस्टार्ट करता है, लाइव एंडपॉइंट जांचता है और विफलता पर स्वतः रोलबैक करता है (रिकवरी स्थिति बेस `CAROOT` के अंतर्गत सहेजी जाती है)।

v5 Node रेडीनेस प्रोब (`examples/compose-node-readiness`) के लिए यह चलाएं:

```sh
mkcert -check-project-ready -config project.json -timeout 10s -json > readiness.json
```

## लोकल CA एक्सपोर्ट, ट्रस्ट और रोटेशन

- **पब्लिक CA एक्सपोर्ट करें** (रोटेशन के दौरान `-overlap` में वर्तमान और अगला दोनों रूट शामिल होते हैं):
  ```sh
  mkcert -export-ca -cert-file rootCA.pem
  mkcert -export-ca -overlap -cert-file dev-roots.pem -json
  ```
- **क्रॉस-मशीन पब्लिक CA ट्रस्ट** (`rootCA-key.pem` को जारीकर्ता होस्ट पर ही रखें):
  ```sh
  mkcert -plan -trust-ca rootCA.pem -sha256 "$fingerprint" -json
  mkcert -trust-ca rootCA.pem -sha256 "$fingerprint"
  mkcert -untrust-ca "$fingerprint"
  ```
- **बिना डाउनटाइम लोकल CA रोटेशन** (`CAROOT` को मूल निर्देशिका पर रखें; खाली `--next-caroot` चुनें):
  ```sh
  mkcert -rotate-ca prepare -next-caroot "$next_caroot" -json
  mkcert -rotate-ca status -check-trust -json
  mkcert -rotate-ca activate
  mkcert -config mkcert.json # लीफ़ प्रमाणपत्र फिर से जारी करें और सर्वर रीलोड करें
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - जारी करने को वापस पलटने के लिए `retire` से पहले `mkcert -rotate-ca rollback` उपयोग करें; v1 रोटेशन स्थिति को अपग्रेड करने के लिए `mkcert -rotate-ca migrate` उपयोग करें।
  - `-deploy-project apply` के बाद Compose एंडपॉइंट और Node ट्रस्ट प्रोब के आधार पर रिटायरमेंट को नियंत्रित करने के लिए `retire` पर `-require-project-ready` (और लागू होने पर `-mtls`) जोड़ें।

## मैनेज्ड प्रोजेक्ट (v2)

`mkcert managed` प्रत्येक डिप्लॉयमेंट जेनरेशन को एक स्पष्ट स्टेट निर्देशिका (`--state`, `--ca`, `--project`) में संग्रहीत करता है और उसे Compose कंटेनरों में `/run/mkcert` (`tls.crt`, `tls.key`, और `ca.pem`) पर रीड-ओनली माउंट करता है। यह [project schema v6](../../schema/mkcert-project-v6.schema.json) का उपयोग करता है।

### Compose डेमो आज़माएं

`8443` और `8080` पोर्ट खाली रखते हुए [examples/compose-node-readiness](../../examples/compose-node-readiness) को कॉपी करें (nginx को `/run/mkcert/tls.crt` और `/run/mkcert/tls.key` पर सेट करें; Homebrew/Scoop से इंस्टॉल होने पर `mkcert` की जगह `mkcert-0disoft` उपयोग करें):

```bash
state="$HOME/.local/share/mkcert-managed-demo"
mk() { mkcert managed "$1" --state "$state" --ca dev "${@:2}"; }

mk init
mkdir -p certs
mk export-ca --out certs/rootCA.pem
docker compose up -d --no-deps frontend
mk register --config project-v6.json
mk plan
# PLAN_ID को आउटपुट किए गए plan_id से बदलें:
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- `mk status --plan PLAN_ID` से स्थिति जांचें, `mk resume --plan PLAN_ID` से रुके हुए रन जारी रखें, या `mk rollback --plan PLAN_ID` से पिछली जेनरेशन बहाल करें।
- **इंक्रीमेंटल Compose रोलआउट**: अपरिवर्तित प्रमाणपत्र `certificate_artifacts` के माध्यम से दोबारा उपयोग होते हैं; `--parallel N` (डिफ़ॉल्ट `2`, अधिकतम `4`) समवर्तीता नियंत्रित करता है; `--group GROUP_ID` `resume` से पहले केवल विफल निर्भरता समूह को `rollback` करने देता है।
- **साझा CA**: अलग-अलग `--project ID` मानों के साथ एक ही `--ca` के विरुद्ध कई मैनिफ़ेस्ट पंजीकृत करें (`authority.projects` प्रत्येक प्रोजेक्ट को ट्रैक करता है)।

### लीगेसी प्रोजेक्ट को माइग्रेट करना

लीगेसी राइटर बंद करें, अपनी पुरानी स्थिति का बैकअप लें, और मैनेज्ड स्टेट निर्देशिका में इम्पोर्ट करें:

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### मैनेज्ड CA रोटेशन और बाहरी TLS अटेस्टेशन

```bash
mk prepare-ca
mk trust --generation next --stores system
mk export-ca --overlap --out dev-roots.pem
# ओवरलैप बंडल के साथ उपभोक्ताओं को रीलोड करें, फिर:
mk activate-ca
mk plan
mk apply --plan DEPLOY_PLAN_ID
mk plan --operation retire
mk apply --plan RETIRE_PLAN_ID
```

रिटायरमेंट से पहले किसी बाहरी CI रनर या रिमोट होस्ट से हस्ताक्षरित TLS सत्यापन अनिवार्य करने के लिए:

1. सत्यापनकर्ता पर एक Ed25519 कुंजी बनाएं (`mkcert managed verifier-keygen --out verifier.key`) और `project.json` में `external_tls` जांच के अंतर्गत उसकी पब्लिक `verifier_key` जोड़ें।
2. 15-मिनट का चैलेंज एक्सपोर्ट करें: `mk challenge --plan RETIRE_PLAN_ID --project PROJECT_ID --check ci-tls --out challenge.json`।
3. सत्यापनकर्ता पर प्रमाणित करें: `mkcert managed attest --challenge challenge.json --key verifier.key --out proof.json`।
4. सबमिट करें और रिटायर करें: `mk submit --plan RETIRE_PLAN_ID --proof proof.json && mk apply --plan RETIRE_PLAN_ID`।

### मैनेज्ड Compose में mTLS

क्लाइंट प्रमाणपत्र पर `client: true` सेट करें, दोनों सेवाओं पर `/run/mkcert/ca.pem` माउंट करें, और `target`, `client_certificate`, `client_target`, `health_path`, तथा `client_probe` (`{ "port": 3000, "path": "/certificates/ready" }`) के साथ एक `tls` जांच कॉन्फ़िगर करें। CA रोटेशन के दौरान, mkcert लीफ़ जोड़े बदलने से पहले स्वतः ओवरलैपिंग ट्रस्ट चरण से गुजरता है।

## अतिरिक्त विकल्प और उपयोग युक्तियां

होस्टनेम से पहले फ़्लैग लगाएं (जैसे, `mkcert -key-file key.pem -cert-file cert.pem example.com '*.example.com'`):

- `-cert-file FILE`, `-key-file FILE`, `-p12-file FILE`: कस्टम आउटपुट पथ।
- `-ecdsa`: P-256 कुंजी उपयोग करें; `-client`: क्लाइंट प्रमाणीकरण प्रमाणपत्र; `-pkcs12`: `.p12` बनाएं (पासवर्ड `changeit`)।
- `-csr CSR`: मौजूदा CSR पर हस्ताक्षर करें (अधिकतम 1 MiB; बिना पासवर्ड के DNS/IP/email/URI SAN समर्थित)।
- **S/MIME**: ईमेल पता (`mkcert name@example.com`) देने पर S/MIME प्रमाणपत्र बनता है।
- **Node.js**: समर्थित Node संस्करणों पर `--use-system-ca` का उपयोग करें या `export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"` सेट करें।
- **मोबाइल डिवाइस**: `mkcert -export-ca -cert-file rootCA.pem` से `rootCA.pem` एक्सपोर्ट करें। iOS/iPadOS सेटिंग्स में इंस्टॉल करके पूर्ण ट्रस्ट सक्षम करें ([प्रोफ़ाइल गाइड](https://support.apple.com/en-us/102400), [ट्रस्ट गाइड](https://support.apple.com/en-ca/102390)), या Android में डीबग ट्रस्ट एंकर कॉन्फ़िगर करें ([Network Security Config](https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa))।
- **`CAROOT`**: सक्रिय CA फ़ोल्डर प्रिंट करने के लिए `mkcert -CAROOT` चलाएं; `CAROOT` एनवायरनमेंट वेरिएबल से इसे ओवरराइड करें।

## डेवलपमेंट और रिलीज़

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# Linux / macOS पर:
go test -race -mod=readonly ./...
```

- रिलीज़ आर्टिफैक्ट Go 1.27.5 का उपयोग करके `bash scripts/build-release.sh <tag> /tmp/mkcert-release` से बनाए जाते हैं ([release.yml](../../.github/workflows/release.yml))।
- वर्ज़न टैग पुश करने पर Linux, macOS और Windows पर **Prepare release** चलता है और GitHub ड्राफ्ट रिलीज़ बनती है; इसे प्रकाशित करने पर [packages.yml](../../.github/workflows/packages.yml) ट्रिगर होता है जो चेकसम सत्यापित करके Homebrew फ़ॉर्मूला और Scoop मैनिफ़ेस्ट अपडेट करता है।
