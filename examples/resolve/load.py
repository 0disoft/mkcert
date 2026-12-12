import json
import ssl
import subprocess

files = json.loads(subprocess.check_output([
    "mkcert", "managed", "resolve", "--directory", "./local-tls",
    "--certificate", "api",
]))
if not files["deployment_id"]:
    raise RuntimeError("No selected deployment")
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(files["cert_file"], files["key_file"])
print("Loaded", files["deployment_id"])
