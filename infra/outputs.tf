output "alb_url" {
  value = "http://${aws_lb.app.dns_name}"
}

output "dashboard_url" {
  value = "https://eu-north-1.console.aws.amazon.com/cloudwatch/home?region=eu-north-1#dashboards/dashboard/${aws_cloudwatch_dashboard.main.dashboard_name}"
}
