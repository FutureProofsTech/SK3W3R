resource "aws_lb_listener" "example" {
  ssl_policy = "ELBSecurityPolicy-2015-05"
  tls_version = "TLSv1"
  insecure_skip_verify = true
}
