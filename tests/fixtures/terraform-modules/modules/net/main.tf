variable "upstream" {}
resource "terraform_data" "vnet" { input = var.upstream }
resource "terraform_data" "subnet" { input = terraform_data.vnet.output }
output "id" { value = terraform_data.subnet.output }
