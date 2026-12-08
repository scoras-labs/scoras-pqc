resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn
}

resource "azurerm_storage_account" "reports" {
  name            = "reports"
  min_tls_version = "TLS1_2"
}

variable "min_tls_version" {
  type    = string
  default = "1.2"
}
