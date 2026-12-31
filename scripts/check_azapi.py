"""Review real plans of azapi, made by Terraform without an Azure account.

Usage: check_azapi.py. It writes a state file as if the resources already existed. The provider
reads a resource before it changes it, so a small server on this machine answers instead of
Azure, with invented identities. Nothing is ever applied.
"""

import json
import base64
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SUBSCRIPTION = "00000000-0000-0000-0000-000000000000"
GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg"
API, IDENTITY = 18443, 18080
CONFIG = """
terraform {
  required_providers {
    azapi = { source = "Azure/azapi", version = "2.14.0" }
  }
}
provider "azapi" {
  use_cli = false
  use_msi = true
  endpoint = [{
    resource_manager_endpoint       = "https://localhost:18443/"
    resource_manager_audience       = "https://localhost:18443/"
    active_directory_authority_host = "https://localhost:18443/"
  }]
}
"""
STORAGE = "Microsoft.Storage/storageAccounts@2023-05-01"
GROUP_RULES = "Microsoft.Network/networkSecurityGroups@2024-05-01"


def ssh(source: str) -> dict:
    return {"properties": {"securityRules": [{"name": "ssh", "properties": {
        "access": "Allow", "direction": "Inbound", "priority": 100, "protocol": "Tcp",
        "sourceAddressPrefix": source, "sourcePortRange": "*", "destinationAddressPrefix": "*",
        "destinationPortRange": "22"}}]}}


def account(**properties: object) -> dict:
    return {"kind": "StorageV2", "sku": {"name": "Standard_LRS"}, "properties": properties}


# Name: type, body now, body wanted (None if it does not exist), and the rules to expect.
CASES = {
    "opened": (STORAGE, account(publicNetworkAccess="Disabled", minimumTlsVersion="TLS1_2"),
               account(publicNetworkAccess="Enabled", minimumTlsVersion="TLS1_0"),
               {"AO-AZURE-102", "AO-AZURE-107"}),
    "same": (STORAGE, account(publicNetworkAccess="Enabled"),
             account(publicNetworkAccess="Enabled"), None),
    "closed": (STORAGE, account(publicNetworkAccess="Enabled"),
               account(publicNetworkAccess="Disabled"), set()),
    "removed": (STORAGE, account(), None, {"AO-AZURE-001"}),
    "ssh": (GROUP_RULES, ssh("10.0.0.0/8"), ssh("*"), {"AO-AZURE-101", "AO-AZURE-003"}),
    "ssh_new": (GROUP_RULES, None, ssh("*"), {"AO-AZURE-101"}),
}


def run(folder: Path, *command: str) -> str:
    environment = os.environ | {
        "ARM_SUBSCRIPTION_ID": SUBSCRIPTION, "ARM_TENANT_ID": SUBSCRIPTION,
        "IDENTITY_ENDPOINT": f"http://localhost:{IDENTITY}/token", "IDENTITY_HEADER": "x",
        "SSL_CERT_FILE": str(folder / "ca.pem") if command[1] == "plan" else ""}
    if not environment["SSL_CERT_FILE"]:
        del environment["SSL_CERT_FILE"]
    result = subprocess.run(command, cwd=folder, text=True, capture_output=True, timeout=180,
                            env=environment)
    if result.returncode:
        raise SystemExit(f"{' '.join(command)} failed:\n{result.stdout[-1500:]}"
                         f"{result.stderr[-3000:]}")
    return result.stdout


class Answers(BaseHTTPRequestHandler):
    """What the provider asks: a token for this machine, and how a resource is now."""

    def do_GET(self) -> None:
        name = self.path.partition("?")[0].rpartition("/")[2]
        if name == "token":
            claims = base64.urlsafe_b64encode(json.dumps(
                {"tid": SUBSCRIPTION, "oid": SUBSCRIPTION}).encode()).decode().rstrip("=")
            self.answer(200, {"access_token": f"e30.{claims}.x", "expires_on": "4102444800",
                              "resource": "x", "token_type": "Bearer"})
        elif name in CASES and CASES[name][1] is not None:
            kind, body = CASES[name][0].partition("@")[0], CASES[name][1]
            self.answer(200, {"id": f"{GROUP}/providers/{kind}/{name}", "name": name,
                              "type": kind, "location": "eastus"} | body)
        else:
            self.answer(404, {"error": {"code": "ResourceNotFound", "message": "Not found."}})

    def answer(self, status: int, content: dict) -> None:
        body = json.dumps(content).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


def serve(folder: Path) -> None:
    run(folder, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", "key.pem", "-out", "ca.pem", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "ca.pem", folder / "key.pem")
    for port in (API, IDENTITY):
        server = HTTPServer(("127.0.0.1", port), Answers)
        if port == API:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()


def dynamic(value: object) -> object:
    """The type of a value, as the state file writes it."""
    if isinstance(value, dict):
        return ["object", {name: dynamic(item) for name, item in value.items()}]
    if isinstance(value, list):
        return ["tuple", [dynamic(item) for item in value]]
    return "bool" if isinstance(value, bool) else "number" if isinstance(value, int) else "string"


def state(version: int, attributes: list[str]) -> dict:
    resources = []
    for name, (kind, body, *_) in CASES.items():
        if body is None:
            continue
        arm = kind.partition("@")[0]
        known = {"type": kind, "name": name, "parent_id": GROUP, "location": "eastus",
                 "id": f"{GROUP}/providers/{arm}/{name}",
                 "body": {"value": body, "type": dynamic(body)},
                 "output": {"value": {}, "type": dynamic({})},
                 "schema_validation_enabled": True, "ignore_casing": False,
                 "ignore_missing_property": True, "ignore_null_property": False}
        resources.append({
            "mode": "managed", "type": "azapi_resource", "name": name,
            "provider": 'provider["registry.terraform.io/azure/azapi"]',
            "instances": [{"schema_version": version, "attributes": {
                key: known.get(key) for key in attributes} | {"identity": []}}]})
    return {"version": 4, "terraform_version": "1.10.5", "serial": 1, "lineage": "test",
            "outputs": {}, "resources": resources}


def main() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        blocks = [CONFIG]
        for name, (kind, _, body, _) in CASES.items():
            if body is not None:
                blocks.append(f'resource "azapi_resource" "{name}" {{\n  type = "{kind}"\n'
                              f'  name = "{name}"\n  parent_id = "{GROUP}"\n'
                              f'  location = "eastus"\n  body = {json.dumps(body)}\n}}\n')
        (folder / "main.tf").write_text("\n".join(blocks), encoding="utf-8")
        run(folder, "terraform", "init", "-input=false", "-no-color")
        [provider] = json.loads(run(folder, "terraform", "providers", "schema", "-json"))[
            "provider_schemas"].values()
        schema = provider["resource_schemas"]["azapi_resource"]
        (folder / "terraform.tfstate").write_text(json.dumps(
            state(schema["version"], list(schema["block"]["attributes"]))), encoding="utf-8")
        serve(folder)
        run(folder, "terraform", "plan", "-refresh=false", "-lock=false", "-input=false",
            "-no-color", "-out=tfplan")
        (folder / "plan.json").write_text(
            run(folder, "terraform", "show", "-json", "tfplan"), encoding="utf-8")
        report = json.loads(run(
            folder, sys.executable, "-m", "andesops", "scan", "--plan", "plan.json", "--risk",
            "--include-addresses"))
        plan = json.loads((folder / "plan.json").read_text(encoding="utf-8"))
    found = {item["address"].partition(".")[2]: {
        signal["rule_id"] for signal in item["signals"] if "RISK" not in signal["rule_id"]}
        for item in report["risk_assessment"]["changes"]}
    wrong = {name: (found.get(name), case[3]) for name, case in CASES.items()
             if found.get(name) != case[3]}
    if wrong:
        for item in plan["resource_changes"]:
            print(json.dumps(item["change"], indent=1)[:3000])
        raise SystemExit(f"Found and expected rules differ: {wrong}")
    print(f"PASS: {len(CASES)} real changes of azapi were reviewed as expected.")


if __name__ == "__main__":
    main()
