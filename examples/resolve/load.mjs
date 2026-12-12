import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createSecureContext } from "node:tls";

const files = JSON.parse(execFileSync("mkcert", [
  "managed", "resolve", "--directory", "./local-tls", "--certificate", "api"
], { encoding: "utf8" }));
if (!files.deployment_id) throw new Error("No selected deployment");
const context = createSecureContext({
  cert: readFileSync(files.cert_file),
  key: readFileSync(files.key_file),
});
console.log("Loaded", files.deployment_id);
