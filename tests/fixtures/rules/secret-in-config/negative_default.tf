# must not fire: no default, and the default of a length
variable "db_password" {
  type      = string
  sensitive = true
}

variable "password_length" {
  type    = number
  default = 24
}
