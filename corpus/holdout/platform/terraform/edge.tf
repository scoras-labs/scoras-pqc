# Edge of the customer portal: load balancer, operator access, database.
variable "db_password" {
  type      = string
  sensitive = true
}

provider "aws" {
  region     = "eu-west-1"
  access_key = "AKIAT4GXQ2LMZN7WPB3D"
  secret_key = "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"
}

resource "tls_private_key" "edge_internal" {
  algorithm = "RSA"
}

resource "aws_key_pair" "ops" {
  key_name   = "platform-ops"
  public_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCplgFwaxbqFxR/lyrEkaV/rMaquPQWVj1wFdISDAsWIqQchDKK4YjT9VeBTtb9lDAb72K48IUOtda8vWkdxvG9aNChZjjvpgQjMuPCEQfoP6aLUJ7Iv1kYse0ixx1P02jUQhTY/KKmgCcBlxpw3bxdxk71N1y4SXiNiO+YTJ9998ci/CRCFgR+o1KWcOXyIwd7QA2uUenadDA3SQLY9MLbtW8cTa4R3UZx2tfabKZfz1nqfkNgIt2Bs5cw3MkhoCpTC+DY/XdZvcreMXQDmlxqlf+h8W/6sjEYGrBb0P+Khug4KJtTIlAJgi4ztCfiKJcDbvANMScqLUH8styONLql ops@platform.example.com"
}

resource "aws_lb_listener" "portal" {
  load_balancer_arn = aws_lb.edge.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.portal.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.portal.arn
  }
}

resource "aws_lb_listener" "partners" {
  load_balancer_arn = aws_lb.edge.arn
  port              = 8443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  certificate_arn   = aws_acm_certificate.partners.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.partners.arn
  }
}

resource "aws_db_instance" "portal" {
  identifier        = "portal"
  engine            = "postgres"
  instance_class    = "db.t4g.medium"
  allocated_storage = 50
  username          = "portal"
  password          = var.db_password
}
