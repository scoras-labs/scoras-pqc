variable "db_password" {
  type      = string
  sensitive = true
}

module "database" {
  source   = "./modules/database"
  password = var.db_password
}
