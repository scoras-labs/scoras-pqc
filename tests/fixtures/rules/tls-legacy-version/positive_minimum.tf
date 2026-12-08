resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  certificate_arn   = var.certificate_arn
}

resource "azurerm_storage_account" "reports" {
  name            = "reports"
  min_tls_version = "TLS1_0"
}
