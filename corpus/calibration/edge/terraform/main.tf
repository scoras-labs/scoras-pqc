# TLS 1.0 is needed by one client until the end of the year.
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  certificate_arn   = var.certificate_arn
}

resource "aws_db_instance" "main" {
  engine   = "postgres"
  username = "app"
  password = "tf-9Xc4Vb6Nf8Hd3Js5Kq7Z"
}

resource "aws_db_instance" "replica" {
  engine   = "postgres"
  username = "app"
  password = var.db_password
}

resource "tls_private_key" "deploy" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

variable "db_password" {
  type      = string
  sensitive = true
}
