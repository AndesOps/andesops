variable "database" {}
locals { address = var.database }
resource "terraform_data" "api" { input = local.address }
