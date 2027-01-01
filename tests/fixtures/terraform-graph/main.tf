# Connections that the JSON plan leaves out. Terraform follows them in its graph.
resource "terraform_data" "database" { input = "orders" }
resource "terraform_data" "network" { count = 2 }
locals {
  database = terraform_data.database.output
  networks = terraform_data.network[*].id
}

resource "terraform_data" "by_local" { input = local.database }
resource "terraform_data" "by_several" {
  for_each = toset(["a.1", "b"])
  input    = local.networks
}
resource "terraform_data" "by_trigger" {
  lifecycle { replace_triggered_by = [terraform_data.database] }
}
module "app" {
  source   = "./modules/app"
  for_each = toset(["east", "west"])
  database = local.database
}
# These two do not need the graph: one is direct, and the other goes through a resource.
resource "terraform_data" "direct" { input = terraform_data.network[1].id }
resource "terraform_data" "after" { input = terraform_data.by_local.id }
