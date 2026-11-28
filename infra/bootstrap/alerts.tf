variable "alert_email" {
  description = "Where alarm emails go, set in terraform.tfvars (git-ignored)"
  type        = string
}

resource "aws_sns_topic" "alerts" {
  name = "phishing-detector-alerts"
}

# here and not in infra/, so the email is confirmed once and survives destroy
resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
