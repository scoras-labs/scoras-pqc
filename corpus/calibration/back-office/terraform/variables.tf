variable "db_user" {
  type    = string
  default = "app"
}

variable "db_password" {
  type      = string
  sensitive = true
  default   = "M7mgxnWQL8GL"
}

variable "report_token" {
  type      = string
  sensitive = true
}

variable "password_length" {
  type    = number
  default = 24
}
