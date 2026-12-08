import { createServer } from "node:http";
import { get } from "node:https";

const caErrors = new Set([
  "CERT_UNTRUSTED",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
]);

function requestAPI() {
  return new Promise((resolve, reject) => {
    const request = get("https://api/", {
      agent: false,
      signal: AbortSignal.timeout(2000),
    }, (response) => {
      const peer = response.socket.getPeerCertificate().fingerprint256;
      response.on("error", reject);
      response.on("end", () => {
        if (response.statusCode < 200 || response.statusCode >= 300) {
          reject({ code: "UPSTREAM_HTTP_ERROR" });
        } else if (!peer) {
          reject({ code: "NO_PEER_CERTIFICATE" });
        } else {
          resolve(peer.replaceAll(":", "").toLowerCase());
        }
      });
      response.resume();
    });
    request.on("error", reject);
  });
}

function failureReason(code) {
  if (caErrors.has(code)) return "ca_untrusted";
  if (code === "ERR_TLS_CERT_ALTNAME_INVALID") return "hostname_mismatch";
  if (code === "UPSTREAM_HTTP_ERROR") return "upstream_http_error";
  if (["ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "ABORT_ERR"].includes(code)) {
    return "upstream_unreachable";
  }
  return "upstream_tls_failed";
}

createServer(async (request, response) => {
  const probe = request.url === "/certificates/ready";
  if (!probe && request.url !== "/") {
    response.writeHead(404).end();
    return;
  }
  try {
    // The app route and its readiness route use the same HTTPS request.
    const peer = await requestAPI();
    if (probe) {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ status: "ready", peer_leaf_sha256: peer }));
    } else {
      response.end("Frontend reached its HTTPS API.\n");
    }
  } catch (error) {
    response.writeHead(503, { "content-type": "application/json" });
    response.end(JSON.stringify({ status: "failed", reason_code: failureReason(error.code) }));
  }
}).listen(3000);
