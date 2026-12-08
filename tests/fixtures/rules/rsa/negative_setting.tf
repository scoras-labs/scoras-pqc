resource "tls_private_key" "deploy" {
  algorithm = var.key_algorithm
}

variable "key_algorithm" {
  type        = string
  description = "Kind of key for the deploy user"
}
