"""Review real plans of azapi and azuread, made by Terraform without an account.

Usage: check_real_plans.py. It writes a state file as if the resources already existed. The
providers sign in, and read a resource before they change it, so a small server on this machine
answers instead of Microsoft, with invented identities. Nothing is ever applied.
"""

import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ZERO = "00000000-0000-0000-0000-000000000000"
SOME, OTHER = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
GROUP = f"/subscriptions/{ZERO}/resourceGroups/rg"
API, IDENTITY = 18443, 18080
MICROSOFT = f"https://localhost:{API}/"
TOKEN = f"http://localhost:{IDENTITY}/token"
CONFIG = {
    "terraform": {"required_providers": {
        "azapi": {"source": "Azure/azapi", "version": "2.14.0"},
        "azuread": {"source": "hashicorp/azuread", "version": "3.10.0"}}},
    "provider": {
        "azapi": {"use_cli": False, "use_msi": True, "endpoint": [{
            "resource_manager_endpoint": MICROSOFT, "resource_manager_audience": MICROSOFT,
            "active_directory_authority_host": MICROSOFT}]},
        "azuread": {"use_cli": False, "use_msi": True, "msi_endpoint": TOKEN,
                    "tenant_id": ZERO}},
}


def arm(api_type: str, /, **body: object) -> dict:
    return {"type": api_type, "parent_id": GROUP, "body": body}


def account(**properties: object) -> dict:
    return arm("Microsoft.Storage/storageAccounts@2023-05-01", kind="StorageV2",
               sku={"name": "Standard_LRS"}, properties=properties) | {"location": "eastus"}


def ssh(source: str) -> dict:
    return arm("Microsoft.Network/networkSecurityGroups@2024-05-01", properties={
        "securityRules": [{"name": "ssh", "properties": {
            "access": "Allow", "direction": "Inbound", "priority": 100, "protocol": "Tcp",
            "sourceAddressPrefix": source, "sourcePortRange": "*",
            "destinationAddressPrefix": "*", "destinationPortRange": "22"}}]},
               ) | {"location": "eastus"}


def subnet(**properties: object) -> dict:
    return arm("Microsoft.Network/virtualNetworks/subnets@2024-05-01", properties={
        "addressPrefix": "10.0.1.0/24"} | properties) | {
            "parent_id": f"{GROUP}/providers/Microsoft.Network/virtualNetworks/net"}


def policy(state: str, control: str, excluded: list[str]) -> dict:
    return {"display_name": "policy", "state": state, "conditions": [{
        "client_app_types": ["all"],
        "applications": [{"included_applications": ["All"]}],
        "users": [{"included_users": ["All"], "excluded_users": excluded}]}],
        "grant_controls": [{"operator": "OR", "built_in_controls": [control]}]}


# Address: how it is now and what is wanted (None if it does not exist), and the rules to expect;
# None if the plan must have no change.
CASES: dict[str, tuple[dict | None, dict | None, set[str] | None]] = {
    "azapi_resource.opened": (
        account(publicNetworkAccess="Disabled", minimumTlsVersion="TLS1_2"),
        account(publicNetworkAccess="Enabled", minimumTlsVersion="TLS1_0"),
        {"AO-AZURE-102", "AO-AZURE-107"}),
    # The provider ignores a property that is only no longer written, unless another one changes.
    "azapi_resource.unset": (account(minimumTlsVersion="TLS1_2"), account(), None),
    "azapi_resource.unset_and_changed": (
        account(minimumTlsVersion="TLS1_2", allowSharedKeyAccess=True),
        account(allowSharedKeyAccess=False), {"AO-AZURE-107"}),
    "azapi_resource.same": (
        account(publicNetworkAccess="Enabled"), account(publicNetworkAccess="Enabled"), None),
    "azapi_resource.closed": (
        account(publicNetworkAccess="Enabled"), account(publicNetworkAccess="Disabled"), set()),
    "azapi_resource.removed": (account(), None, {"AO-AZURE-001"}),
    "azapi_resource.ssh": (ssh("10.0.0.0/8"), ssh("*"), {"AO-AZURE-101", "AO-AZURE-003"}),
    "azapi_resource.ssh_new": (None, ssh("*"), {"AO-AZURE-101"}),
    "azapi_resource.subnet": (
        subnet(privateEndpointNetworkPolicies="Enabled", networkSecurityGroup={
            "id": f"{GROUP}/providers/Microsoft.Network/networkSecurityGroups/nsg"}),
        subnet(privateEndpointNetworkPolicies="Disabled"), {"AO-AZURE-002"}),
    "azapi_update_resource.new": (
        None, account(publicNetworkAccess="Enabled"), {"AO-AZURE-122"}),
    "azapi_resource_action.stop": (
        None, {"type": "Microsoft.Compute/virtualMachines@2024-07-01", "action": "deallocate",
               "resource_id": f"{GROUP}/providers/Microsoft.Compute/virtualMachines/vm"},
        {"AO-AZURE-122"}),

    "azuread_directory_role_assignment.admin": (
        None, {"role_id": "62e90394-69f5-4237-9190-012177145e10", "principal_object_id": SOME},
        {"AO-ENTRA-001", "AO-ENTRA-006"}),
    "azuread_app_role_assignment.graph": (
        None, {"app_role_id": "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9",
               "principal_object_id": SOME, "resource_object_id": OTHER},
        {"AO-ENTRA-002", "AO-ENTRA-006"}),
    "azuread_conditional_access_policy.off": (
        policy("enabled", "mfa", [SOME]), policy("disabled", "mfa", [SOME]), {"AO-ENTRA-003"}),
    "azuread_conditional_access_policy.lock": (
        None, policy("enabled", "block", []), {"AO-ENTRA-004"}),
    "azuread_application.removed": ({"display_name": "removed"}, None, {"AO-ENTRA-005"}),
    "azuread_application.open": (
        {"display_name": "open", "sign_in_audience": "AzureADMyOrg"},
        {"display_name": "open", "sign_in_audience": "AzureADMultipleOrgs"}, {"AO-ENTRA-007"}),
    "azuread_group.members": (
        {"display_name": "team", "security_enabled": True, "members": [SOME]},
        {"display_name": "team", "security_enabled": True, "members": [SOME, OTHER]},
        {"AO-ENTRA-006"}),
}
NAMED = ("azapi_resource", "azapi_update_resource")


def run(folder: Path, *command: str) -> str:
    environment = os.environ | {
        "ARM_SUBSCRIPTION_ID": ZERO, "ARM_TENANT_ID": ZERO,
        "IDENTITY_ENDPOINT": TOKEN, "IDENTITY_HEADER": "x"}
    if command[1] == "plan":
        environment["SSL_CERT_FILE"] = str(folder / "ca.pem")
    result = subprocess.run(command, cwd=folder, text=True, capture_output=True, timeout=180,
                            env=environment)
    if result.returncode:
        raise SystemExit(f"{' '.join(command)} failed:\n{result.stderr[-6000:]}")
    return result.stdout


class Answers(BaseHTTPRequestHandler):
    """What the providers ask: a token for this machine, and how a resource is now."""

    def do_GET(self) -> None:
        name = self.path.partition("?")[0].rpartition("/")[2]
        now = CASES.get(f"azapi_resource.{name}", (None,))[0]
        if name == "token":
            claims = base64.urlsafe_b64encode(json.dumps(
                {"tid": ZERO, "oid": ZERO, "appid": ZERO}).encode()).decode().rstrip("=")
            self.answer(200, {"access_token": f"e30.{claims}.x", "expires_on": "4102444800",
                              "expires_in": "86400", "resource": "x", "token_type": "Bearer"})
        elif now is not None:
            kind = now["type"].partition("@")[0]
            self.answer(200, {"id": self.path.partition("?")[0], "name": name, "type": kind,
                              "location": "eastus"} | now["body"])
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


def complete(block: dict, value: dict) -> dict:
    """The state file needs every attribute, also inside the blocks."""
    result: dict = {}
    for name, item in block.get("attributes", {}).items():
        known = value.get(name)
        result[name] = {"value": known, "type": dynamic(known)} if (
            item.get("type") == "dynamic" and known is not None) else known
    for name, item in block.get("block_types", {}).items():
        found = value.get(name)
        result[name] = [complete(item["block"], one) for one in found or []] if (
            item["nesting_mode"] in ("list", "set")) else None
    return result


def state(schemas: dict[str, dict]) -> dict:
    resources = []
    for address, (now, _, _) in CASES.items():
        if now is None:
            continue
        kind, name = address.split(".")
        if kind in NAMED:
            arm_type = now["type"].partition("@")[0]
            identity = (f"{now['parent_id']}/{arm_type.rpartition('/')[2]}/{name}"
                        if arm_type.count("/") > 1 else f"{GROUP}/providers/{arm_type}/{name}")
            now = now | {"name": name, "output": {}, "schema_validation_enabled": True,
                         "ignore_casing": False, "ignore_missing_property": True,
                         "ignore_null_property": False}
        else:
            identity = f"/{kind.removeprefix('azuread_')}s/{SOME}"
        source = "azure/azapi" if kind.startswith("azapi") else "hashicorp/azuread"
        resources.append({
            "mode": "managed", "type": kind, "name": name,
            "provider": f'provider["registry.terraform.io/{source}"]',
            "instances": [{"schema_version": schemas[kind]["version"], "attributes":
                           complete(schemas[kind]["block"], now | {"id": identity})}]})
    return {"version": 4, "terraform_version": "1.10.5", "serial": 1, "lineage": "test",
            "outputs": {}, "resources": resources}


def main() -> None:
    wanted: dict[str, dict] = {}
    for address, (_, after, _) in CASES.items():
        if after is not None:
            kind, name = address.split(".")
            wanted.setdefault(kind, {})[name] = after | ({"name": name} if kind in NAMED else {})
            if kind == "azapi_update_resource":
                wanted[kind][name].pop("location", None)
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        (folder / "main.tf.json").write_text(
            json.dumps(CONFIG | {"resource": wanted}), encoding="utf-8")
        run(folder, "terraform", "init", "-input=false", "-no-color")
        providers = json.loads(run(folder, "terraform", "providers", "schema", "-json"))
        schemas = {kind: schema for provider in providers["provider_schemas"].values()
                   for kind, schema in provider["resource_schemas"].items()}
        (folder / "terraform.tfstate").write_text(json.dumps(state(schemas)), encoding="utf-8")
        serve(folder)
        run(folder, "terraform", "plan", "-refresh=false", "-lock=false", "-input=false",
            "-no-color", "-out=tfplan")
        (folder / "plan.json").write_text(
            run(folder, "terraform", "show", "-json", "tfplan"), encoding="utf-8")
        report = json.loads(run(
            folder, sys.executable, "-m", "andesops", "scan", "--plan", "plan.json", "--risk",
            "--include-addresses"))
        plan = json.loads((folder / "plan.json").read_text(encoding="utf-8"))
    found = {item["address"]: {signal["rule_id"] for signal in item["signals"]
                               if "RISK" not in signal["rule_id"]}
             for item in report["risk_assessment"]["changes"]}
    wrong = {address for address, case in CASES.items() if found.get(address) != case[2]}
    for item in plan["resource_changes"]:
        if item["address"] in wrong:
            print(item["address"], "found", found.get(item["address"]), "expected",
                  CASES[item["address"]][2], json.dumps(item["change"])[:3000])
    if wrong:
        raise SystemExit(f"{len(wrong)} changes were not reviewed as expected.")
    print(f"PASS: {len(CASES)} changes of azapi and azuread were reviewed as expected.")


if __name__ == "__main__":
    main()
