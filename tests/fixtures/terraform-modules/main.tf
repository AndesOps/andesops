variable "gen" { default = 1 }
locals { hidden = terraform_data.base.output }
resource "terraform_data" "base" { input = var.gen }
resource "terraform_data" "counted" {
  count = 2
  input = terraform_data.base.output
}
resource "terraform_data" "keyed" {
  for_each = toset(["east", "we.st[0]"])
  input    = terraform_data.counted[0].output
}
resource "terraform_data" "one_key" { input = terraform_data.keyed["we.st[0]"].output }
resource "terraform_data" "splat" { input = terraform_data.counted[*].output }
resource "terraform_data" "via_local" { input = local.hidden }
module "net" {
  source   = "./modules/net"
  for_each = toset(["a", "b"])
  upstream = module.fwd.out
}
module "fwd" {
  source = "./modules/fwd"
  value  = terraform_data.base.output
}
module "late" {
  source     = "./modules/net"
  upstream   = "x"
  depends_on = [terraform_data.splat]
}
resource "terraform_data" "sink" { input = module.net["a"].id }
resource "terraform_data" "after" { depends_on = [module.late] }
