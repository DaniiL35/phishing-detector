resource "aws_cloudwatch_log_group" "app" {
  name              = "/phishing-detector/app"
  retention_in_days = 7
}

# todo: dashboard, sns topic, alarms
