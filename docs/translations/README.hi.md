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
tag=v3.13.1
git clone --branch "$tag" --single-branch https://github.com/0disoft/mkcert
cd mkcert
go build -mod=readonly -ldflags "-X main.Version=$tag" .
```

### ब्राउज़र NSS ट्रस्ट टूल और अपस्ट्रीम पैकेज

- **NSS (`certutil`)**: `brew install nss` (macOS), `libnss3-tools` (Debian/Ubuntu), `nss-tools` (Fedora/RHEL), `nss` (Arch), या `mozilla-nss-tools` (openSUSE)।
- **अपस्ट्रीम `FiloSottile/mkcert`**: [अपस्ट्रीम इंस्टॉलेशन गाइड](https://github.com/FiloSottile/mkcert#installation) देखें।

### कमांड सहायता और शेल पूर्णता (v3.4)

अवलोकन के लिए `mkcert -help` का उपयोग करें या किसी एक प्रबंधित कमांड के लिए सहायता मांगें। सहायता बिना इनिशियलाइज़ किए गए CA के भी काम करती है।

```sh
mkcert managed renew --help
mkcert managed rollback --help
```

अपने वर्तमान शेल में संबंधित पंक्ति चलाएं। जनरेट की गई स्क्रिप्ट `mkcert` और `mkcert-0disoft` दोनों के लिए शीर्ष-स्तरीय फ़्लैग, प्रबंधित कमांड और उनके विकल्पों को पूरा करती हैं। यदि दूसरे नाम से इंस्टॉल है, तो कमांड में निष्पादन योग्य फ़ाइल बदलें।

| शेल | इस सत्र के लिए सक्षम करें |
| --- | --- |
| Bash | `source <(mkcert completion bash)` |
| Zsh | `autoload -Uz compinit && compinit && source <(mkcert completion zsh)` |
| Fish | `mkcert completion fish \| source` |
| PowerShell | `mkcert completion powershell \| Out-String \| Invoke-Expression` |

पहले स्क्रिप्ट की समीक्षा करने के लिए आउटपुट को किसी फ़ाइल में रीडायरेक्ट करें, उदाहरण के लिए `mkcert completion bash > mkcert.bash`। यदि होस्टनाम का शाब्दिक नाम `completion` है, तो प्रमाणपत्र जारी करने के लिए `mkcert -- completion` का उपयोग करें।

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
| मैनेज्ड PEM डिप्लॉयमेंट और रिज्यूम करने योग्य रोटेशन | [`mkcert managed`](#मैनेज्ड-प्रोजेक्ट-v3) |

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
mkcert -check -config mkcert.json -json   # Exits 0 if all reusable, 3 if issuance/renewal needed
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
  mkcert -config mkcert.json # Reissue leaf certs and reload servers
  mkcert -rotate-ca retire -sha256 "$old_fingerprint" -config mkcert.json -json
  ```
  - जारी करने को वापस पलटने के लिए `retire` से पहले `mkcert -rotate-ca rollback` उपयोग करें; v1 रोटेशन स्थिति को अपग्रेड करने के लिए `mkcert -rotate-ca migrate` उपयोग करें।
  - `-deploy-project apply` के बाद Compose एंडपॉइंट और Node ट्रस्ट प्रोब के आधार पर रिटायरमेंट को नियंत्रित करने के लिए `retire` पर `-require-project-ready` (और लागू होने पर `-mtls`) जोड़ें।

## मैनेज्ड प्रोजेक्ट (v3)

`mkcert managed` प्रत्येक डिप्लॉयमेंट जेनरेशन को एक स्पष्ट स्टेट निर्देशिका (`--state`, `--ca`, `--project`) में संग्रहीत करता है और उसे Compose कंटेनरों में `/run/mkcert` (`tls.crt`, `tls.key`, और `ca.pem`) पर रीड-ओनली माउंट करता है। मौजूदा [v6 मैनिफ़ेस्ट](../../schema/mkcert-project-v6.schema.json) अब भी काम करते हैं। नई अथॉरिटी डिफ़ॉल्ट रूप से v3 का उपयोग करती हैं। एक ही जेनरेशन साझा करने वाले एकाधिक फ़ाइल गंतव्यों और अधिकतम एक Compose प्रोजेक्ट के लिए [v7](../../schema/mkcert-project-v7.schema.json) का उपयोग करें।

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

प्रत्येक फ़ाइल निर्देशिका को उसके चयनित प्रमाणपत्र और एक v1 `deployment.json` मिलता है। जांच ID द्वारा किसी डिप्लॉयमेंट का संदर्भ लेती हैं। Compose जांच का `target` एक बाइंडिंग चुनता है। डिफ़ॉल्ट रूप से `apply`, `resume` और `rollback` प्रोजेक्ट पर चलते हैं। सक्रिय फ़ाइल गंतव्यों को हटाने या स्थानांतरित करने से पहले अपंजीकृत (unregister) करें।

[v3 रिपोर्ट](../../schema/mkcert-managed-report-v3.schema.json) में `action` के स्थान पर `operation` पढ़ें और एक ही प्रोजेक्ट होने पर भी `authority.projects[ID]` का उपयोग करें। प्रत्येक प्रविष्टि का अपना `revision` और वैकल्पिक `pending_plan` होता है। जब कोई अन्य प्रोजेक्ट अनुमोदन की प्रतीक्षा कर रहा हो तब स्वतंत्र डिप्लॉयमेंट चल सकते हैं। परस्पर विरोधी फ़ाइल निर्देशिकाएं और Compose प्रोजेक्ट आरक्षित रहते हैं। CA रोटेशन लंबित डिप्लॉयमेंट की प्रतीक्षा करता है। योजना की वैधता CA युग (epoch) और चयनित प्रोजेक्ट के संशोधन व सक्रिय जेनरेशन पर निर्भर करती है।

### फ़ाइल डिप्लॉयमेंट शुरू करें (v3.9)

एक नई प्रोजेक्ट निर्देशिका में चलाएं। मौजूदा अथॉरिटी के लिए `init` छोड़ दें। `PLAN_ID` को `plan` से प्राप्त ID से बदलें। ये चरण ट्रस्ट इंस्टॉल नहीं करते।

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

- `scaffold` एक नया मैनिफ़ेस्ट मान्य करता है और बनाता है। यह फ़ाइलों को ओवरराइट करने से इनकार करता है। डिफ़ॉल्ट `file` प्रीसेट `api` प्रमाणपत्र (डिफ़ॉल्ट नाम `localhost`) के साथ एक v6 प्रोजेक्ट लिखता है। `multi` `local-tls` और `worker-tls` के साथ v7 का उपयोग करता है। v6 `compose` प्रीसेट `compose.yaml` में `web` सेवा की अपेक्षा करता है। v6 `mtls` प्रीसेट क्लाइंट प्रमाणपत्र और प्रमाणित `/health` जांच जोड़ता है। दोनों जांच `127.0.0.1:8443` का उपयोग करती हैं। लागू करने से पहले सेवा, नाम और पोर्ट अनुकूलित करें।
- `context show` और `context clear` उपयोगकर्ता कॉन्फ़िगरेशन निर्देशिका (`mkcert-0disoft/context.json`) के अंतर्गत डिफ़ॉल्ट की जांच करते हैं और उन्हें हटाते हैं। डिफ़ॉल्ट `--state` समर्थन वाले कमांड पर निर्देशिकाओं के बीच लागू होते हैं। स्पष्ट फ़्लैग प्राथमिकता पाते हैं। `--state` और `--ca` दोनों देने, या `--no-context` का उपयोग करने से सभी डिफ़ॉल्ट बायपास हो जाते हैं। स्टेट या CA बदलने से सहेजा गया प्रोजेक्ट हट जाता है। `--all`, रिटायरमेंट और योजना के अनुसार स्थिति इसे अनदेखा करते हैं। `unregister` के लिए स्पष्ट प्रोजेक्ट आवश्यक है। विरासत में मिले लक्ष्य stderr पर प्रिंट होते हैं।
- `resolve` किसी विश्वसनीय डिप्लॉयमेंट निर्देशिका से चयनित जेनरेशन पढ़ता है, PEM जोड़े, फ़िंगरप्रिंट और जारीकर्ता हस्ताक्षर की जांच करता है, और कुंजी सामग्री के बिना निरपेक्ष पथ प्रिंट करता है। खाली `deployment_id` का अर्थ जोड़े को अनलोड करना है। `--watch` पहले मैनिफ़ेस्ट की प्रतीक्षा करता है और बदले गए स्नैपशॉट को JSON पंक्तियों के रूप में स्ट्रीम करता है। पोलिंग (डिफ़ॉल्ट 1s, न्यूनतम 100ms) छोटे चरणों से चूक सकती है। अमान्य सामग्री त्रुटि के साथ स्ट्रीम समाप्त कर देती है। PATH पर `mkcert` के साथ वन-शॉट लोडिंग के लिए [Node.js](../../examples/resolve/load.mjs), [Go](../../examples/resolve/main.go) और [Python](../../examples/resolve/load.py) देखें।

### डिप्लॉयमेंट नीतियां और ऑडिट रिपोर्ट (v3.8)

[स्कीमा 8](../../schema/mkcert-project-v8.schema.json) v3 स्टेट पर v7 का विस्तार करता है। ऑप्ट-इन करने के लिए `schema_version` को 8 सेट करें और नीचे दिए गए एक या दोनों फ़ील्ड जोड़ें। यह अंश `local` और `gateway` गंतव्यों तथा चार मौजूदा `external_tls` जांचों की कल्पना करता है। नीति प्रोजेक्ट के लिए v3.8 या बाद का उपयोग करें। मौजूदा v6 और v7 मैनिफ़ेस्ट में बदलाव की आवश्यकता नहीं है।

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

`PLAN_ID` को लौटाई गई योजना ID से बदलें। `rollout` के लिए कम से कम दो गंतव्य आवश्यक हैं। प्रत्येक गंतव्य ठीक एक बार असाइन करें। चरण और उनके गंतव्य क्रम में चलते हैं, और प्रत्येक कॉन्फ़िगर की गई स्थानीय जांच उत्तीर्ण होनी चाहिए। `observe` एक सकारात्मक Go अवधि की प्रतीक्षा करता है और अंत में चरण की फिर से जांच करता है। `require_previous_healthy` आगे बढ़ने से पहले पिछले चरण की फिर से जांच करता है। फ़ाइल गंतव्य पूरे प्लान के कमिट होने तक उम्मीदवार को `staged` के अंतर्गत दिखाता है। Compose चरण उस गंतव्य से बंधी प्रत्येक सेवा को कन्वर्ज करते हैं।

`rollback_stage` के साथ, विफल चरण अपने स्पर्श किए गए गंतव्यों को उल्टे क्रम में पुनर्स्थापित करता है। कारण ठीक करें और रिकवरी पूरी करने तथा उसी उम्मीदवार के साथ फिर से प्रयास करने के लिए `managed resume --state STATE --ca dev --plan PLAN_ID` का उपयोग करें। `rollback_all` पूरी योजना को वापस लेता है। पूर्ण रोलबैक के बाद नई योजना उपयोग करें। मैन्युअल `--deployment` चयन नीति क्रम को ओवरराइड नहीं कर सकता। v3.13 से, मैनेज्ड mTLS CA रोटेशन के लिए `rollout` रखें और `rotation-plan` से क्रम जांचें।

`approval` नीति `renew --apply` और `watch --apply` सहित डिप्लॉयमेंट को स्वतः गेट करती है। प्रत्येक बाहरी जांच को ठीक एक आवश्यक प्रविष्टि या समूह को असाइन करें। प्रत्येक समूह अलग-अलग सत्यापनकर्ता कुंजियों से वैध हस्ताक्षर गिनता है। उदाहरण को `primary` के साथ `remote` में दो अलग कुंजियां चाहिए। एग्जिट 4 का अर्थ है उम्मीदवार प्रमाण की प्रतीक्षा कर रहा है। नीचे दिए गए चैलेंज, अटेस्ट, सबमिट और रिज्यूम चरण उपयोग करें। हस्ताक्षरित प्रोजेक्ट डाइजेस्ट दोनों नीतियों को कवर करता है। प्रोजेक्ट या उम्मीदवार में बदलाव पुराने अनुमोदन को अमान्य कर देता है। CA रिटायरमेंट को अब भी प्रत्येक प्रमाणपत्र के लिए लाइव कवरेज चाहिए। अनुमोदन नीति के बिना, `--require-external-tls` अब भी सभी बाहरी जांचों की मांग करता है।

`history` रिटायर किए गए प्रोजेक्ट सहित रखे गए प्लान सूचीबद्ध करता है। `inspect` एक प्लान चुनता है। `audit.plans` में चरण, चरण परिणाम, प्रमाण स्थिति और निष्पादन समय के साथ पिछले और उम्मीदवार फ़िंगरप्रिंट की तुलना करें। रोलबैक किया गया उम्मीदवार अब लाइव नहीं हो सकता। समय माप v3.8 द्वारा चलाए गए कार्यों से शुरू होता है; पुराने रिकॉर्ड अज्ञात मान छोड़ देते हैं। इतिहास छंटाई निष्पादन रिकॉर्ड को उनकी योजना के साथ हटा देती है।

### नमूना अवलोकन, बैच अनुमोदन और रिकवरी पूर्वावलोकन (v3.12)

दोहराई गई जांचों के लिए [स्कीमा 9](../../schema/mkcert-project-v9.schema.json) चुनें और `rollout.stages` में इस चरण का उपयोग करें। अंत में एक जांच के लिए v8 `observe` रखें। प्रति चरण दो फ़ील्ड में से केवल एक चुनें।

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

प्रारंभिक डिप्लॉयमेंट जांच अलग से चलती है। यह उदाहरण 5 सेकंड से शुरू होकर चरण का 12 बार नमूना लेता है। प्रत्येक नमूना परिनियोजित फ़ाइलों या Compose स्थिति और कॉन्फ़िगर किए गए स्थानीय प्रोब की जांच करता है। अंतिम नमूना आंशिक अंतराल के लिए भी अवधि सीमा पर पड़ता है। छूटा हुआ अंतराल विफलता गिना जाता है। लगातार तीसरी विफलता या अप्राप्य न्यूनतम मौजूदा विफलता नीति को ट्रिगर करता है। लगातार विफलता की अनुमति डिफ़ॉल्ट रूप से शून्य होती है। अधिकतम 10,000 नमूनों के साथ अवधि से अधिक न होने वाला सकारात्मक अंतराल उपयोग करें। बाधित विंडो रिज्यूम पर पूरी तरह पुनः प्रारंभ होती है। गणना के लिए `plan.stage_runs[].observation` देखें।

```sh
mkcert managed challenge --state STATE --ca dev --plan PLAN_ID --outstanding --out-dir challenges
mkcert managed attest --challenge-dir challenges --key verifier.key --out-dir proofs
mkcert managed submit --state STATE --ca dev --plan PLAN_ID --proof-dir proofs
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation resume --format table
mkcert managed diff --state STATE --ca dev --plan PLAN_ID --operation rollback --format table
```

- प्रति योजना समर्पित निर्देशिकाओं का उपयोग करें। सत्यापनकर्ता होस्ट पर चैलेंज स्थानांतरित करें और हस्ताक्षरित JSON फ़ाइलें लौटाएं। अपने स्वयं के होस्ट पर प्रति सत्यापनकर्ता कुंजी एक बार `attest` चलाएं; यह अन्य कुंजियों के चैलेंज छोड़ देता है। प्राइवेट कुंजियां सत्यापनकर्ता होस्ट पर ही रखें। मौजूदा एकल-फ़ाइल कमांड अब भी काम करते हैं।
- `--outstanding` बिना समाप्त हुए चैलेंज का दोबारा उपयोग करता है और संतुष्ट जांचों को बाहर रखता है। प्रत्येक चैलेंज 15 मिनट तक वैध रहता है। समाप्त चैलेंज बदलते समय नई आउटपुट निर्देशिकाएं उपयोग करें। भिन्न फ़ाइलें कभी ओवरराइट नहीं होतीं। सबमिशन सहेजने से पहले पूरी निर्देशिका को मान्य करता है और सटीक डुप्लिकेट को दो बार गिने बिना स्वीकार करता है। शेष आवश्यकताओं के लिए `batch.approvals` जांचें। तैयार होने पर `managed resume --state STATE --ca dev --plan PLAN_ID` चलाएं।
- रिकवरी पूर्वावलोकन डिप्लॉयमेंट योजनाओं पर लागू होते हैं। वे लाइव सेवाओं से संपर्क किए बिना या योजना को संशोधित किए बिना सहेजी गई स्थिति और स्थानीय कलाकृतियों का निरीक्षण करते हैं। कलाकृति स्थिति, अवरोधक, अनुमोदन प्रभाव और चरण क्षतिपूर्ति के लिए `diff.recovery` देखें। अनुमति होने पर `--deployment ID` एक मैन्युअल रोलआउट लक्ष्य चुनता है। पूर्ण रोलबैक में पहले के चरण शामिल होते हैं। निष्पादन के दौरान लाइव जांच अब भी चलती हैं।

### निष्पादन इतिहास (v3.10)

```sh
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20
mkcert managed history --state ./state --ca dev --project app --since 30d --status failed --limit 20 --cursor TOKEN
mkcert managed history --state ./state --ca dev --operation rollback --limit 10
```

- सीमा के बिना, `history` अब भी सभी मिलान लौटाता है। `--limit` को 1–1000 पर सेट करें और उन्हीं फ़िल्टर के साथ `audit.next_cursor` को `TOKEN` के रूप में पास करें। कर्सर न होने का अर्थ अंतिम पृष्ठ है। यह एक लाइव दृश्य है; अनुरोधों के बीच अपडेट की गई योजनाएं खिसक सकती हैं।
- निष्पादित योजनाएं पहले आती हैं (नवीनतम रन पहले), फिर निर्माण समय के अनुसार अनिष्पादित योजनाएं। `--since` `30d` या `24h` जैसी सकारात्मक अवधि स्वीकार करता है और दिनांक-रहित योजनाओं को बाहर रखता है। `--operation` योजना प्रकार (`deploy`, `retire`) या नवीनतम क्रिया (`apply`, `resume`, `rollback`) से मेल खाता है। `--status` योजना चरण या नवीनतम रन परिणाम (`success`, `failed`, `awaiting_external`) से मेल खाता है।
- नए निष्पादन `plans/PLAN_ID.json.events/` के अंतर्गत प्रति निष्पादन ID एक परमाणु JSONL खंड का उपयोग करते हैं। प्रत्येक खंड 1 MiB तक सीमित है। पुराने `.json.runs` सरणियां अब भी पठनीय हैं। पुराने रिलीज़ नए ईवेंट नहीं देख सकते। डिस्पोज़ेबल `history-index/` कैश मांग पर फिर से बनाया जाता है; अपग्रेड के बाद पहली क्वेरी सभी रखे गए प्लान पढ़ सकती है।
- `deployment_status` और `audit_status` को स्वतंत्र रूप से जांचें। यदि कोई कमांड `audit_write_failed` और डिप्लॉयमेंट स्थिति `complete` के साथ बाहर निकलता है, तो डिप्लॉयमेंट कमिट हो चुका है। फिर से प्रयास करने से पहले `managed status --plan PLAN_ID` जांचें। ऑडिट संग्रहण अलग से बहाल करें। बाहरी अनुमोदन अब भी एग्जिट कोड 4 उपयोग करता है।

### क्रमिक डिप्लॉयमेंट (v3.2)

कम से कम दो गंतव्यों वाले v7 प्रोजेक्ट के लिए, एक सामान्य डिप्लॉय प्लान से शुरू करें। नीचे दिया गया उदाहरण फ़ाइल उपभोक्ता को स्टेज करता है, उसे रोलबैक करता है, फिर उसी उम्मीदवार से दोनों गंतव्यों को डिप्लॉय करता है।

```sh
mkcert managed apply --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed status --state STATE --ca dev --plan PLAN_ID
mkcert managed rollback --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment local
mkcert managed resume --state STATE --ca dev --plan PLAN_ID --deployment gateway
```

डिप्लॉयमेंट ID द्वारा `plan.rollout` पढ़ें। `staged` चरण वाला सफल चरण प्रोजेक्ट को आरक्षित छोड़ देता है। फ़ाइल उपभोक्ताओं को पहले से ही स्टेज की गई जेनरेशन परोसनी चाहिए। शेष सभी लक्ष्यों को संसाधित करने के लिए बिना चयनकर्ता के `resume` उपयोग करें। अंतिम चरण कमिट या बाहरी अनुमोदन से पहले पूरे प्रोजेक्ट की फिर से जांच करता है। अनुमोदन की प्रतीक्षा के दौरान लक्ष्य को रोलबैक करने से पिछला प्रमाण साफ़ हो जाता है। आगे बढ़ने से पहले बाधित लक्ष्य रोलबैक को दोहराएं।

कमिट के बाद केवल पूरे-प्रोजेक्ट का रोलबैक उपलब्ध है। mTLS ट्रस्ट ओवरलैप के लिए पूरे-प्रोजेक्ट का `apply` या घोषित रोलआउट नीति उपयोग करें। Compose गंतव्य बदलने के लिए पूरे-प्रोजेक्ट का `apply` आवश्यक है। क्रमिक प्लान जर्नल बनाने के बाद सभी राइटर को v3.2 या नए पर रखें।

### मैनेज्ड v2 अथॉरिटी को माइग्रेट करें

राइटर रोकें, मूल स्थिति का बैकअप लें और लंबित योजनाओं व CA रोटेशन को समाप्त करें। एक अलग, गैर-मौजूद गंतव्य रूट के साथ प्रति CA एक बार चलाएं। प्राइवेट कुंजियों की दोनों प्रतियों की सुरक्षा करें।

```sh
mkcert managed upgrade --state OLD --ca dev --check
mkcert managed upgrade --state OLD --ca dev --out NEW
mkcert managed upgrade --state NEW --ca dev --verify
```

मौजूदा माउंट और माइग्रेशन रिकॉर्ड के लिए OLD को उसके मूल पथ पर रखें। स्थानांतरण OLD को फ़्रीज़ कर देता है और CA पहचान व डिप्लॉयमेंट इतिहास को सुरक्षित रखता है। बाधित स्थानांतरण को उसी `--out` के साथ फिर से प्रयास करें। लागू न की गई योजनाओं को फिर से बनाएं। माइग्रेट की गई अथॉरिटी को बदलने या डिप्लॉयमेंट शुरू करने से पहले वापस जाने के लिए `mkcert managed upgrade --state NEW --ca dev --revert` चलाएं। बदलाव कमिट करने के बाद NEW के साथ जारी रखें। मौजूदा v2 स्थिति माइग्रेशन तक लीगेसी मोड में रहती है। केवल लीगेसी स्थिति बनाने के लिए `init --compat-v2` का उपयोग करें।

### पंजीकरण से पहले मान्य करें

```sh
mkcert managed validate --config project-v6.json
mkcert managed validate --config project-v6.json --ca dev --compose
```

CA इनिशियलाइज़ करने या स्टेट निर्देशिका बनाने से पहले यह रीड-ओनली जांच चलाएं। यह मैनिफ़ेस्ट के `ca_id` का उपयोग करता है जब तक कि `--ca` अपेक्षित ID निर्दिष्ट न करे। Compose कॉन्फ़िगरेशन को हल करने और संदर्भित सेवाओं के अस्तित्व की जांच करने के लिए `--compose` जोड़ें। JSON रिपोर्ट में `validation.compose_status` शामिल होता है। अमान्य इनपुट के लिए कमांड शून्येतर के साथ बाहर निकलता है और प्रमाणपत्र, लक्ष्य या जांच की पहचान होने पर `reason_code`, `validation.field` और `validation.resource_id` की रिपोर्ट करता है। लाइव TLS और एप्लिकेशन तैयारी की जांच डिप्लॉयमेंट के दौरान होती है।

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
# Replace PLAN_ID with the emitted plan_id:
mk apply --plan PLAN_ID
curl --cacert certs/rootCA.pem https://localhost:8443/
curl --fail http://127.0.0.1:8080/certificates/ready
```

- `mk status --plan PLAN_ID` से स्थिति जांचें, `mk resume --plan PLAN_ID` से रुके हुए रन जारी रखें, या `mk rollback --plan PLAN_ID` से पिछली जेनरेशन बहाल करें।
- **इंक्रीमेंटल Compose रोलआउट**: अपरिवर्तित प्रमाणपत्र `certificate_artifacts` के माध्यम से दोबारा उपयोग होते हैं। मैनेज्ड `apply` केवल तब CA की प्राइवेट कुंजी पढ़ता है जब उसे किसी प्रमाणपत्र पर हस्ताक्षर करने की आवश्यकता होती है और डिप्लॉयमेंट कमिट करने से पहले लाइव सेवाओं पर कॉन्फ़िगर की गई जांच चलाता है। `--parallel N` (डिफ़ॉल्ट `2`, अधिकतम `4`) समवर्तीता नियंत्रित करता है, और `--group GROUP_ID` `resume` से पहले केवल विफल निर्भरता समूह को `rollback` करने देता है।
- **साझा CA**: अलग-अलग `--project ID` मानों के साथ एक ही `--ca` के विरुद्ध कई मैनिफ़ेस्ट पंजीकृत करें (`authority.projects` प्रत्येक प्रोजेक्ट को ट्रैक करता है)।

### स्थानीय ऐप पर डिप्लॉय करें

एक ही होस्ट पर सीधे चलने वाले ऐप के लिए, प्रोजेक्ट को उसके मैनिफ़ेस्ट के सापेक्ष एक समर्पित `file_target` निर्देशिका दें। पहली बार दावा किए जाने पर निर्देशिका खाली होनी चाहिए। इसे सोर्स कंट्रोल से बाहर रखें और ऐप को इसे पढ़ने की अनुमति दें।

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

सामान्य `register`, `plan`, और `apply` कमांड का उपयोग करें। ऐप को `local-tls/deployment.json` को एक स्नैपशॉट के रूप में पढ़ने दें और दोनों PEM पथों के लिए एक ही जेनरेशन का उपयोग करें। स्कीमा संस्करण `1` है। `staged` या `reverting` पर `staged` लोड करें ताकि लाइव जांच उम्मीदवार को देख सकें। `active` पर `active` का उपयोग करें। शून्य चयनित जेनरेशन का अर्थ है लोड करने के लिए कोई प्रबंधित जोड़ा नहीं है। चयनित `deployment_id` बदलने पर पुनः लोड करें। `certificates.api.cert_file`, `certificates.api.key_file`, और `ca_file` को `local-tls` के सापेक्ष हल करें। CA फ़ाइल में जारीकर्ता का पब्लिक प्रमाणपत्र होता है।

वैकल्पिक `host` जांच `http://127.0.0.1:8080/ready` का अनुरोध करती है। ऐप को स्वयं अपना HTTPS अनुरोध करने दें और `{"status":"ready","peer_leaf_sha256":"<observed SHA-256 fingerprint>"}` के साथ HTTP 200 लौटाएं। mkcert जारी प्रमाणपत्र से फ़िंगरप्रिंट की तुलना करता है। प्रत्येक `host` जांच के लिए उसी प्रमाणपत्र की TLS जांच भी आवश्यक है।

`resume` स्टेज की गई डिप्लॉयमेंट ID बनाए रखता है। `rollback` मैनिफ़ेस्ट को पिछली सत्यापित जेनरेशन पर, या पहले डिप्लॉयमेंट को रोलबैक करने के बाद `inactive` पर स्विच करता है। फ़ाइल उपभोक्ताओं के सेवानिवृत्त होने के बाद अपंजीकृत करने से मैनिफ़ेस्ट निष्क्रिय हो जाता है। फ़ाइल उपभोक्ताओं और रोलबैक के लिए एक्सपोर्ट की गई जेनरेशन लक्ष्य निर्देशिका में बनी रहती हैं।

### प्रमाणपत्र नवीनीकरण जांचें और लागू करें

```sh
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --check
mkcert managed renew --state STATE --ca dev --project PROJECT_ID --apply
```

`--check` `renewal.certificates` में प्रत्येक प्रमाणपत्र की क्रिया, कारण, वर्तमान समाप्ति और नवीनीकरण विंडो की रिपोर्ट करता है। इसके लिए केवल CA का पब्लिक प्रमाणपत्र चाहिए। एग्जिट स्थिति `0` का अर्थ है कि प्रत्येक प्रमाणपत्र दोबारा उपयोग हो सकता है, `3` का अर्थ है एक या अधिक को जारी करने की आवश्यकता है, और `1` का अर्थ है जांच अवरुद्ध या विफल रही। जब CA के पास एक ही पंजीकृत प्रोजेक्ट हो तो `--project` छोड़ दें।

एक नवीनीकरण पास के लिए शेड्यूलर या CI जॉब से सीधे `--apply` चलाएं। पुन: प्रयोज्य प्रमाणपत्रों वाले प्रोजेक्ट को शून्य नई योजनाओं, कलाकृतियों या Compose कॉल की आवश्यकता होती है। जब जारी करने की आवश्यकता होती है, तो कमांड सामान्य डिप्लॉयमेंट प्लान ID लौटाता है और कॉन्फ़िगर होने पर फ़ाइल प्रकाशन व लाइव जांच सहित इसे लागू करता है। लंबित योजना के लिए `managed resume --plan ID` या `managed rollback --plan ID` का उपयोग करें। जब CA रोटेशन चल रहा हो, तो रिपोर्ट में `renewal.rotation_ca_sha256` शामिल होता है। केवल-कॉन्फ़िगरेशन परिवर्तन और CA रोटेशन के लिए सामान्य डिप्लॉयमेंट वर्कफ़्लो का उपयोग करें।

साझा CA के लिए, प्रत्येक पंजीकृत प्रोजेक्ट की रिपोर्ट या नवीनीकरण करने हेतु `--all` जोड़ें:

```sh
mkcert managed renew --state STATE --ca dev --all --check --parallel 2
mkcert managed renew --state STATE --ca dev --all --apply
```

`renewal.projects` प्रोजेक्ट ID क्रम में परिणाम सूचीबद्ध करता है, जिसमें प्रत्येक प्रोजेक्ट के प्रमाणपत्र निर्णय और लागू होने पर योजना ID होती है। रीड-ओनली जांच `--parallel` समवर्ती आकलन तक का उपयोग करके सभी प्रोजेक्ट की रिपोर्ट करती है। कोई भी त्रुटि एग्जिट कोड `3` पर प्राथमिकता रखती है। Apply एक समय में एक प्रोजेक्ट संसाधित करता है और पहली विफलता या लंबित अनुमोदन पर रुक जाता है। पूर्ण प्रोजेक्ट कमिट रहते हैं, और बाद के प्रोजेक्ट `not_run` चिह्नित होते हैं। `resume` या `rollback` से लंबित योजना हल करें, फिर वर्तमान स्थिति का पुनर्मूल्यांकन करने के लिए बैच को फिर से चलाएं।

उस रन द्वारा बनाए गए प्रत्येक डिप्लॉयमेंट पर अनुमोदन आवश्यक करने के लिए नवीनीकरण apply में `--require-external-tls` जोड़ें। इस मोड के लिए नवीनीकरण की आवश्यकता वाले प्रोजेक्ट में `external_tls` जांच होनी चाहिए। एग्जिट कोड `4` प्रतीक्षारत योजना की पहचान करता है।

### नवीनीकरण विंडो और डिप्लॉयमेंट की निगरानी करें (v3.7)

```sh
mkcert managed watch --state STATE --ca dev --all --live --once
mkcert managed watch --state STATE --ca dev --project app --events jsonl
mkcert managed watch --state STATE --ca dev --all --parallel 2 --apply
```

`watch` v3 स्टेट पर फ़ोरग्राउंड में चलता है। एक बार निरीक्षण करने के लिए पहले कमांड से शुरू करें। केवल `--apply` पहली बार जारी करने सहित जारी करना और डिप्लॉयमेंट सक्षम करता है। `--all` नए पंजीकृत प्रोजेक्ट शामिल करता है। दायरा सीमित करने के लिए `--project ID` चुनें या एकल-प्रोजेक्ट अथॉरिटी के लिए दोनों चयनकर्ता छोड़ दें। Ctrl+C से रोकें। रीबूट के बाद तुरंत पुनर्मूल्यांकन करने के लिए कमांड पुनः प्रारंभ करें।

- प्रोजेक्ट `--parallel` वर्कर तक (डिफ़ॉल्ट 2, रेंज 1–4) के साथ स्वतंत्र रूप से चलते हैं। Watch सबसे पहली नवीनीकरण विंडो या अगले पोल (`--interval 5m`, न्यूनतम 1s) पर जागता है। विफलताएं 1s से लेकर 5 मिनट और अंतराल में जो कम हो उस तक एक्सपोनेंशियल बैकऑफ़ के साथ फिर से प्रयास करती हैं। CA रोटेशन नवीनीकरण को रोकता है।
- `--live` सहेजे गए लीफ़ फ़िंगरप्रिंट के विरुद्ध कमिट की गई फ़ाइल जेनरेशन, Compose कॉन्फ़िगरेशन व कंटेनर तैयारी और कॉन्फ़िगर की गई स्थानीय TLS/mTLS जांचों की भी जांच करता है। केवल ड्रिफ़्ट कभी पुनः डिप्लॉयमेंट ट्रिगर नहीं करता। बाधित योजनाओं को अलग से हल करें। लंबित डिप्लॉयमेंट सक्रिय-जेनरेशन जांच छोड़ देते हैं।
- नए डिप्लॉयमेंट के लिए बाहरी प्रमाण आवश्यक करने हेतु `--apply` में `--require-external-tls` जोड़ें। Watch कभी भी लंबित योजनाओं को अनुमोदित या रिज्यूम नहीं करता। `approval.overdue` `--approval-timeout` (अंतिम योजना फ़ाइल अपडेट के बाद से डिफ़ॉल्ट 24h) के बाद अनसुलझी जांचों को चिह्नित करता है। `managed doctor` से निरीक्षण करें और सामान्य चैलेंज, सबमिट और रिज्यूम वर्कफ़्लो का उपयोग करें।
- मानक आउटपुट [JSON Lines ईवेंट स्कीमा](../../schema/mkcert-managed-watch-v1.schema.json) का पालन करता है। प्रत्येक प्रक्रिया के भीतर अपरिवर्तित अवलोकन दबा दिए जाते हैं। CI के लिए `--once` उपयोग करें। एग्जिट प्राथमिकता विफलता या ड्रिफ़्ट (1), रिज्यूम के लिए तैयार सहित लंबित अनुमोदन (4), जारी करना आवश्यक या समाप्त हो रहा (3), फिर सफलता (0) है।

### स्थायी निगरानी और उपयोगकर्ता सेवाएं (v3.11)

```sh
mkcert managed watch --state STATE --ca dev --all --persist --once
mkcert managed events --state STATE --ca dev --project app --since 24h
mkcert managed events --state STATE --ca dev --cursor 42 --follow
```

- `--persist` प्रिंट करने से पहले अथॉरिटी के अंतर्गत `watch.json` में प्रोजेक्ट चेकपॉइंट और JSONL ईवेंट इतिहास कमिट करता है। प्रत्येक ईवेंट में उस अथॉरिटी के भीतर एक `event_id` और बढ़ता हुआ `sequence` होता है। पुनः प्रारंभ करने पर वर्तमान प्रमाणपत्रों और स्थिति की तुरंत पुनः जांच होती है। मेल खाने वाले चेकपॉइंट डुप्लिकेट दमन और पुनः प्रयासों के लिए उपयोग की जाने वाली विफलता गणना को बहाल करते हैं। अपरिवर्तित `--once` जांच अपना एग्जिट कोड बनाए रखते हुए कुछ भी प्रिंट नहीं कर सकती।
- प्रत्येक उपभोक्ता अपना अंतिम संसाधित अनुक्रम सहेजता है और उसे एक अनन्य `--cursor` के रूप में पास करता है (ऊपर 42 बदलें)। `--follow` हर सेकंड पोल करता है। प्रतिधारण सात दिन, अधिकतम 4,096 ईवेंट और चेकपॉइंट सहित 8 MiB है। पुराने रिकॉर्ड लिखते समय ट्रिम कर दिए जाते हैं। समाप्त हो चुका कर्सर त्रुटि लौटाता है; उपलब्ध इतिहास दोहराने के लिए इसे छोड़ दें। प्रोजेक्ट फ़िल्टर अथॉरिटी-व्यापी ईवेंट को बाहर रखते हैं।
- शेड्यूलर आवधिक जांचों को उनकी समयसीमा से पहले अधिकतम 5% (अधिकतम 30s) तक फैलाता है। यह कम से कम हर पांच मिनट में या कम होने पर कॉन्फ़िगर किए गए अंतराल पर रजिस्ट्री को ताज़ा करता है। प्रकाशन अब भी वर्तमान संशोधनों और संसाधन दावों की जांच करता है। प्रति अथॉरिटी केवल एक निरंतर या स्थायी वॉचर चलता है।

```sh
mkcert managed service install --state STATE --ca dev --all --dry-run
mkcert managed service install --state STATE --ca dev --all
mkcert managed service status --state STATE --ca dev
mkcert managed service uninstall --state STATE --ca dev
```

एक स्थिर बाइनरी स्थान से इंस्टॉल करें। उपयोगकर्ता सेवा Windows Task Scheduler, macOS LaunchAgent या उपयोगकर्ता प्रबंधक के साथ Linux systemd के माध्यम से तुरंत और लॉगिन पर शुरू होती है। यह निरपेक्ष पथ पिन करती है, रनटाइम पर सहेजे गए संदर्भ को अनदेखा करती है और हमेशा ईवेंट सहेजती है। एक प्रोजेक्ट देखने के लिए `--all` के बजाय `--project ID` उपयोग करें। इंस्टॉल करने से पहले `--dry-run` से पूर्वावलोकन करें। **केवल install में `--apply` जोड़ने से ही स्वचालित जारी करना और डिप्लॉयमेंट सक्षम होता है।** पहले फ़ोरग्राउंड वॉचर रोकें। सेटिंग बदलने या बाइनरी स्थानांतरित करने के लिए अनइंस्टॉल करें और फिर से इंस्टॉल करें। हटाने से CA, प्रमाणपत्र और ईवेंट इतिहास सुरक्षित रहते हैं।

### स्वतंत्र प्रोजेक्ट को समानांतर में नवीनीकृत करें (v3.1)

व्यक्तिगत विफलताओं और अनुमोदन प्रतीक्षाओं से आगे जारी रखने के लिए v3 स्टेट पर `--all --independent` का उपयोग करें। प्रत्येक प्रोजेक्ट अलग से कमिट होता है। `--parallel` समवर्ती प्रोजेक्ट को सीमित करता है (डिफ़ॉल्ट 2, रेंज 1–4)। CA रोटेशन अब भी नवीनीकरण को रोकता है।

```sh
mkcert managed renew --state STATE --ca dev --all --independent --apply --parallel 2 --require-external-tls
mkcert managed renew --state STATE --ca dev --all --independent --check
mkcert managed renew --state STATE --ca dev --all --independent --resume-ready
```

प्रत्येक `renewal.projects[]` पंक्ति में उसका `project_id`, `plan_id` और `approval.outstanding_checks` पढ़ें। प्रत्येक बकाया जांच के लिए नीचे दिए गए चैलेंज, अटेस्ट और सबमिट चरण चलाएं। `apply` दोहराने से लंबित योजनाएं बनी रहती हैं। `check` स्टेज किए गए प्रमाणपत्रों को बढ़ावा दिए बिना `approval.ready` रिपोर्ट करता है।

`--resume-ready` CA के अंतर्गत पहले से बाहरी सत्यापन की प्रतीक्षा कर रहे **सभी** डिप्लॉयमेंट पर विचार करता है, जिनमें व्यक्तिगत रूप से शुरू की गई योजनाएं भी शामिल हैं। यह कोई नई योजना शुरू नहीं करता, प्रमाणों और स्थानीय जांचों को फिर से मान्य करता है और प्रत्येक सहेजी गई योजना के विकल्पों का उपयोग करता है। दायरे को एक योजना तक सीमित करने के लिए `resume --plan ID` का उपयोग करें। बाधित डिप्लॉयमेंट को `resume` या `rollback` के माध्यम से अलग से हल करें।

गणना के लिए `summary` उपयोग करें। `ready_to_resume` `awaiting_external` का एक उपसमुच्चय है। एग्जिट प्राथमिकता विफलता (1), अनुमोदन लंबित (4), जांच पर जारी करना आवश्यक (3), फिर सफलता (0) है। आंशिक सफलता कभी भी अन्य प्रोजेक्ट को पूर्ववत नहीं करती।

### प्रोजेक्ट को अपंजीकृत करें और डिप्लॉयमेंट साफ़ करें

प्रोजेक्ट को अपंजीकृत करने से पहले उसके Compose कंटेनर हटाएं या उसके फ़ाइल उपभोक्ताओं को सेवानिवृत्त करें। केवल-फ़ाइल डिप्लॉयड प्रोजेक्ट या Docker इंजन रिकॉर्ड के बिना पुराने Compose डिप्लॉयमेंट के लिए, उसके उपभोक्ताओं को सेवानिवृत्त करने के बाद `--confirm-inactive` उपयोग करें। चल रहे और रुके हुए Compose कंटेनर, जांचे गए इंजन पर बाइंड माउंट, लंबित योजनाएं और CA रोटेशन अपंजीकरण को रोक सकते हैं।

```sh
mkcert managed unregister --state STATE --ca dev --project PROJECT_ID
mkcert managed prune --state STATE --ca dev
mkcert managed prune --state STATE --ca dev --apply
```

`prune` प्रत्येक कलाकृति के निपटान का पूर्वावलोकन करता है। `--apply` माउंट इन्वेंट्री को ताज़ा करने के बाद पात्र Compose कलाकृतियों को हटाता है। सक्रिय डिप्लॉयमेंट, पुन: उपयोग की गई PEM निर्देशिकाएं, फिर से शुरू करने योग्य योजनाएं और रोलबैक कलाकृतियां उपलब्ध रहती हैं। केवल-फ़ाइल डिप्लॉयमेंट और मेल खाने वाले रिकॉर्डेड Docker इंजन के बिना कलाकृतियां यथावत रहती हैं। सफ़ाई से पहले प्रबंधित Compose फ़ाइलों को रिकॉर्डेड इंजन के जीवनचक्र के भीतर रखें और कोई भी मैन्युअल कंटेनर परिवर्तन पूरा करें। ऐतिहासिक योजनाएं `status --plan` के माध्यम से उपलब्ध रहती हैं।

### मैनेज्ड प्रोजेक्ट का पूर्वावलोकन और निदान करें (v3.6)

```sh
mkcert managed diff --state STATE --ca dev --project app --format table
mkcert managed doctor --state STATE --ca dev --all --format summary
mkcert managed status --state STATE --ca dev --project app --deployment local --format json
```

v3 स्टेट पर, `diff`, `doctor` और `status` `--format json|table|summary` स्वीकार करते हैं। JSON डिफ़ॉल्ट बना रहता है। स्वचालन के लिए [v3 रिपोर्ट स्कीमा](../../schema/mkcert-managed-report-v3.schema.json) का उपयोग करें। ये निरीक्षण प्रमाणपत्र जारी नहीं करते, योजनाएं नहीं सहेजते या सेवाएं शुरू नहीं करते। ये अथॉरिटी लॉक लेते हैं, इसलिए लंबा निरीक्षण लेखन में देरी कर सकता है।

- `diff` पंजीकृत कॉन्फ़िगरेशन के पूर्ण `apply` का पूर्वावलोकन करता है। एक प्रोजेक्ट चुनें, या एकल-प्रोजेक्ट CA के लिए ID छोड़ दें। गेटेड योजना का पूर्वावलोकन करने के लिए `--require-external-tls` जोड़ें। `--deployment ID` गंतव्य पंक्तियों और गणनाओं को फ़िल्टर करता है। प्रमाणपत्र निर्णय और अनुमोदन दायरा प्रोजेक्ट-व्यापी रहते हैं। सभी प्रमाणपत्र पुन: प्रयोज्य होने पर भी पूर्ण `apply` एक नई फ़ाइल जेनरेशन प्रकाशित करता है। Compose `converge` Compose up के लिए चयनित सेवाओं को सूचीबद्ध करता है; Docker तय करता है कि किन कंटेनरों को बदलना है। `detach` पुरानी सेवाओं को चलते रहने देता है। जब Compose जानकारी अनुपलब्ध हो, तो एग्जिट 0 पर भी आगे बढ़ने से पहले `diff.unknown` जांचें।
- `doctor` पब्लिक CA, रिकॉर्डेड ट्रस्ट स्थान, पंजीकरण, प्रमाणपत्र निर्णय, सहेजी गई कलाकृतियां, प्रकाशित फ़ाइल जेनरेशन, Compose कॉन्फ़िगरेशन और कंटेनर तैयारी तथा बाहरी प्रमाण सहित लंबित योजनाओं की जांच करता है। `--all` या `--project ID` उपयोग करें। लंबित डिप्लॉयमेंट सामान्य नवीनीकरण निर्णयों से अलग रिकवरी या अनुमोदन स्थिति की रिपोर्ट करते हैं। समीक्षा के लिए प्रत्येक समस्या में `next_command` तर्क सरणी होती है। एग्जिट 0 का अर्थ है कोई समस्या नहीं मिली। `action_required` के साथ एग्जिट 1 का अर्थ है निष्कर्षों की समीक्षा करें। यह लाइव TLS एंडपॉइंट या साइनिंग-की उपलब्धता का परीक्षण नहीं करता।
- `status` सक्रिय गंतव्यों को फ़िल्टर करने के लिए `--project ID` और/या `--deployment ID` स्वीकार करता है। `--plan ID` के साथ सहेजी गई योजना को अलग से क्वेरी करें। v6 मैनिफ़ेस्ट के लिए डिफ़ॉल्ट गंतव्य ID `default` है।

### मैनेज्ड स्टेट और इतिहास (v3.5)

स्वतंत्र नवीनीकरण प्रत्येक प्रोजेक्ट के स्नैपशॉट को उसके प्रोजेक्ट लॉक के तहत पढ़ता है। प्रकाशन नवीनतम सूचकांक की फिर से जांच करता है, केवल बदले हुए स्नैपशॉट लिखता है और परमाणु रूप से सूचकांक को बदल देता है। मौजूदा v3 स्टेट बिना माइग्रेशन के काम करता है। पूर्ण रिपोर्ट में अब भी प्रत्येक प्रोजेक्ट शामिल होता है।

```sh
mkcert managed prune --state STATE --ca dev --history
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d
mkcert managed prune --state STATE --ca dev --keep-generations 10 --older-than 90d --apply
```

कोई भी इतिहास विकल्प केवल v3 स्नैपशॉट और सहेजी गई योजनाओं का चयन करता है। पहले पूर्वावलोकन करें। पात्र प्रविष्टियां मौजूद होने पर ID, आकार और कारणों के लिए `prune.history` और अनुमानित कुल फ़ाइल आकार के लिए `prune.reclaimable_bytes` जांचें। `--apply` के साथ, हटाई गई योजनाओं को अब `status --plan` से क्वेरी नहीं किया जा सकता। डिप्लॉयमेंट कलाकृतियां सादे `prune` द्वारा अलग से प्रबंधित की जाती हैं।

अकेले `--history` सभी असुरक्षित रिकॉर्ड का चयन करता है। `--keep-generations N` सुरक्षित रिकॉर्ड सहित योजनाओं और स्नैपशॉट के लिए अलग-अलग प्रति प्रोजेक्ट नवीनतम N फ़ाइलें रखता है। मल्टी-प्रोजेक्ट योजनाएं एक अलग समूह बनाती हैं। `--older-than` फ़ाइल संशोधन समय का उपयोग करता है और पूरे दिन (प्रत्येक 24 घंटे) या `12h` जैसी Go अवधि स्वीकार करता है। संयोजित होने पर दोनों फ़िल्टर को हटाने की अनुमति देनी होगी। सक्रिय स्नैपशॉट, लंबित और वर्तमान योजनाएं, रोलबैक श्रृंखलाएं और Compose माउंट की जांच के लिए आवश्यक योजनाएं सुरक्षित रहती हैं। सफ़ाई अनन्य अथॉरिटी लॉक लेती है।

### लीगेसी प्रोजेक्ट को माइग्रेट करना

लीगेसी राइटर बंद करें, अपनी पुरानी स्थिति का बैकअप लें, और मैनेज्ड स्टेट निर्देशिका में इम्पोर्ट करें:

```bash
mk init --from-caroot /path/to/old/CAROOT
mkcert managed migrate-project --ca dev --project web --config mkcert.json --out project.json
mk register --config project.json --legacy mkcert.json
```

### डिप्लॉयमेंट पूरा होने से पहले बाहरी TLS प्रमाण की मांग करें

अपनी नामांकित Ed25519 `verifier_key` मानों के साथ एक या अधिक `external_tls` जांच पंजीकृत करें। डिप्लॉयमेंट की योजना बनाते समय `--require-external-tls` उपयोग करें। प्रारंभिक apply सेवाओं को उम्मीदवार पर स्विच करता है, कॉन्फ़िगर की गई स्थानीय जांच चलाता है, और स्थिति `4` तथा चरण `awaiting_external` के साथ बाहर निकलता है।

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

प्रत्येक बाहरी जांच के लिए नया प्रमाण सबमिट करें। प्रत्येक चैलेंज 15 मिनट के लिए वैध होता है और डिप्लॉयमेंट प्लान, स्टेज की गई जेनरेशन व लीफ़ फ़िंगरप्रिंट को बांधता है। Resume प्रमाणों की जांच करता है और जेनरेशन को सक्रिय चिह्नित करने से पहले स्थानीय डिप्लॉयमेंट स्वास्थ्य की फिर से जांच करता है। प्रतीक्षा के दौरान `managed rollback --plan PLAN_ID` पिछली जेनरेशन को बहाल कर सकता है। v3 योजनाओं के लिए दोनों होस्ट पर v3 उपयोग करें। हस्ताक्षरित चैलेंज CA युग, प्रोजेक्ट संशोधन और डिप्लॉयमेंट ID को भी बांधते हैं।

### रिज्यूम करने योग्य CA रोटेशन (v3.13)

```sh
mkcert managed rotation-plan --state STATE --ca dev --format table
mkcert managed rotate --state STATE --ca dev --apply
mkcert managed rotate --state STATE --ca dev --resume
mkcert managed rotate --state STATE --ca dev --resume --confirm-retire ROTATION_ID
```

1. कवरेज, निर्भरताओं, लंबित योजनाओं और रिकॉर्डेड ट्रस्ट स्थानों का निरीक्षण करने के लिए v3 स्टेट पर `rotation-plan` उपयोग करें। अवरोधक एग्जिट 1 लौटाते हैं। भविष्य के एंडपॉइंट स्वास्थ्य और बाहरी अनुमोदन `rotation_plan.unconfirmed` के अंतर्गत अलग से सूचीबद्ध हैं।
2. `--apply` के साथ एक बार प्रारंभ करें। अथॉरिटी `rotation-run.json` में रोटेशन ID और प्रोजेक्ट प्लान ID रिकॉर्ड करती है। कमांड अगला CA तैयार करता है, ट्रस्ट जांचता है, उसे सक्रिय करता है और क्रम में प्रोजेक्ट माइग्रेट करता है। यदि यह `trust` पर रुकता है, तो रिकॉर्ड किए गए स्थानों में नया पब्लिक रूट सत्यापित करें। इच्छित स्टोर के साथ `managed trust --generation next` उपयोग करें या नीचे बताए अनुसार पब्लिक ओवरलैप बंडल वितरित करें। वर्कफ़्लो OS ट्रस्ट स्वतः इंस्टॉल नहीं करता।
3. किसी व्यवधान के बाद, रिपोर्ट की गई समस्या ठीक करें और `--resume` उपयोग करें। एग्जिट 4 के लिए लौटाई गई `plan_id` हेतु बाहरी प्रमाण आवश्यक हैं। ऊपर दिए गए चैलेंज, अटेस्ट और सबमिट कमांड उपयोग करें, फिर रिज्यूम करें। पंजीकरण सेट अपरिवर्तित रखें। `rotation.recovery` की समीक्षा करें और डिप्लॉयमेंट रिकवरी के लिए `managed diff --plan PLAN_ID --operation rollback` उपयोग करें। पूर्ण नीति रोलबैक के लिए अगली रोटेशन रिज्यूम पर बनी नई योजना चाहिए।
4. **`awaiting_confirmation` पर रुकें और सत्यापित करें कि सभी उपभोक्ता माइग्रेट हो चुके हैं।** रिटायरमेंट अधिकृत करने के लिए `ROTATION_ID` को `rotation.rotation_id` से बदलें। पुष्टि पुनः प्रयासों में बनी रहती है। कमांड मैनेज्ड mTLS बंडलों को केवल नए रूट के साथ पुनः डिप्लॉय करता है, फिर मौजूदा रिटायरमेंट जांच चलाता है और स्वामित्व वाला पुराना ट्रस्ट हटा देता है। रिटायरमेंट योजना को नए बाहरी प्रमाणों की आवश्यकता हो सकती है। जांचें कि `rotation.phase` `complete` के बराबर है।

घोषित रोलआउट के साथ, Compose पहले पिछले लीफ़ के साथ दोनों रूट लोड करता है। नए लीफ़ के नीति क्रम में आगे बढ़ने से पहले TLS और क्लाइंट प्रोब उत्तीर्ण होने चाहिए। एक ही mTLS प्रमाणपत्र एक्सपोर्ट करने वाले किसी भी फ़ाइल गंतव्य को Compose गंतव्य के बाद रखें। असंबंधित फ़ाइलें अपना चरण क्रम रखती हैं। ट्रस्ट ओवरलैप स्विच के दौरान प्रमाणपत्र संगतता बनाए रखता है। कंटेनर रीस्टार्ट अब भी कनेक्शन बाधित कर सकते हैं। इस वर्कफ़्लो के दौरान सभी राइटर को v3.13 या नए पर रखें। मैन्युअल रोटेशन के लिए नीचे दिए गए व्यक्तिगत CA कमांड उपलब्ध रहते हैं।

### मैनेज्ड CA रोटेशन और बाहरी TLS अटेस्टेशन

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

`activate-ca` के बाद, v3.2 ऊपर के प्रति-प्रोजेक्ट डिप्लॉयमेंट चरणों को रोटेशन बैच से बदल सकता है। रिटायरमेंट की योजना बनाने से पहले इन्हें चलाएं।

```bash
mk renew --all --independent --rotation --check
mk renew --all --independent --rotation --apply --parallel 2
```

जारी करने की आवश्यकता होने पर `check` कोड 3 के साथ बाहर निकलता है। `apply` दोहराने से पहले से माइग्रेट की गई कलाकृतियां बिना दोबारा डिप्लॉय किए सत्यापित होती हैं। प्रत्येक नए डिप्लॉयमेंट को गेट करने के लिए `apply` में `--require-external-tls` जोड़ें। प्रमाण सबमिट करने के बाद, `mk renew --all --independent --rotation --resume-ready` उपयोग करें। रिटायरमेंट अपने स्वयं के प्रमाणों के साथ एक अलग योजना बनी रहती है।

साझा CA के साथ, रिटायरमेंट एक बार में `--parallel` प्रोजेक्ट तक (1–4, डिफ़ॉल्ट 2) जांचता है और `project_checks` के अंतर्गत प्रोजेक्ट ID क्रम में परिणाम रिपोर्ट करता है। यह लाइव जांचों के बाद कॉन्फ़िगरेशन व साक्ष्य की फिर से जांच करता है और क्रमिक रूप से ट्रस्ट प्रविष्टियां हटाता है।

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

रिपॉजिटरी रूट से `go build .` के साथ बिल्ड करें। [main.go](../../main.go) रिलीज़ संस्करण और प्रोसेस स्ट्रीम को [internal/app](../../internal/app) में पास करता है, जो CLI कमांड, स्टेट पर्सिस्टेंस और डिप्लॉयमेंट वर्कफ़्लो संभालता है।

| पैकेज | जिम्मेदारी |
| --- | --- |
| [certificate](../../internal/certificate) | लीफ़ प्रमाणपत्र नीति, फ़िंगरप्रिंट और पुन: उपयोग निर्णय |
| [fileio](../../internal/fileio) | आउटपुट पथ जांच, लॉक, स्टेज्ड राइट्स और प्लेटफ़ॉर्म अनुमतियां |
| [managed](../../internal/managed) | प्रोजेक्ट और अथॉरिटी मॉडल, Compose निर्भरता समूह और समानांतर कार्य |
| [truststore](../../internal/truststore) | सिस्टम, NSS और Java ट्रस्ट संचालन |
| [verification](../../internal/verification) | TLS और mTLS प्रोब, प्रमाणपत्र पिनिंग और HTTP स्वास्थ्य जांच |

यूनिट परीक्षण कोड के पास ही रहते हैं। सभी पैकेज और [रिलीज़ जांच](../../tests) शामिल करने के लिए रूट से नीचे दिए गए कमांड चलाएं।

```sh
go vet -mod=readonly ./...
go test -mod=readonly ./...
# On Linux / macOS:
go test -race -mod=readonly ./...
```

- रिलीज़ आर्टिफैक्ट Go 1.27.5 का उपयोग करके `bash scripts/build-release.sh <tag> /tmp/mkcert-release` से बनाए जाते हैं ([release.yml](../../.github/workflows/release.yml))।
- Linux रिलीज़ स्मोक टेस्ट Compose डेमो के साथ बिल्ड की गई बाइनरी का उपयोग करता है। यह प्रारंभिक रोलआउट सत्यापित करता है, फ़्रंटएंड को रोककर दूसरे रोलआउट को बाधित करता है, और जांचता है कि फ़्रंटएंड वापस आने के बाद `resume` उसी स्टेज किए गए प्रमाणपत्र को सक्रिय करता है।
- वर्ज़न टैग पुश करने पर Linux, macOS और Windows पर **Prepare release** चलता है और GitHub ड्राफ्ट रिलीज़ बनती है; इसे प्रकाशित करने पर [packages.yml](../../.github/workflows/packages.yml) ट्रिगर होता है जो चेकसम सत्यापित करके Homebrew फ़ॉर्मूला और Scoop मैनिफ़ेस्ट अपडेट करता है।
