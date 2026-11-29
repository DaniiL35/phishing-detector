resource "aws_cloudwatch_log_group" "app" {
  name              = "/${local.name}/app"
  retention_in_days = 7
}

# made in bootstrap/
data "aws_sns_topic" "alerts" {
  name = "${local.name}-alerts"
}

locals {
  alb = aws_lb.app.arn_suffix
  tg  = aws_lb_target_group.app.arn_suffix
  asg = aws_autoscaling_group.app.name

  logs       = "SOURCE '${aws_cloudwatch_log_group.app.name}'"
  parse_scan = "${local.logs} | parse @message \"verdict=* score=* served_by=* (*)\" as verdict, score, instance, az | filter ispresent(verdict)"
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = local.name

  dashboard_body = jsonencode({
    start = "-PT1H"
    widgets = [
      # healthy and unhealthy targets, plus EC2's own status check
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title     = "Are the instances healthy?"
          region    = local.region
          view      = "singleValue"
          sparkline = true
          period    = 60
          metrics = [
            ["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", local.tg, "LoadBalancer", local.alb, { label = "Healthy", stat = "Minimum", color = "#2ca02c" }],
            ["AWS/ApplicationELB", "UnHealthyHostCount", "TargetGroup", local.tg, "LoadBalancer", local.alb, { label = "Unhealthy", stat = "Maximum", color = "#d62728" }],
            ["AWS/EC2", "StatusCheckFailed", "AutoScalingGroupName", local.asg, { label = "Status check failed", stat = "Maximum", color = "#ff7f0e" }],
          ]
        }
      },
      # memory and disk use from the CloudWatch agent
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title  = "Memory and disk %"
          region = local.region
          view   = "gauge"
          stat   = "Average"
          period = 60
          yAxis  = { left = { min = 0, max = 100 } }
          metrics = [
            ["CWAgent", "mem_used_percent", "AutoScalingGroupName", local.asg, { label = "Memory" }],
            ["CWAgent", "disk_used_percent", "AutoScalingGroupName", local.asg, { label = "Disk /" }],
          ]
        }
      },
      # one CPU gauge per running instance
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title  = "CPU % per instance"
          region = local.region
          view   = "gauge"
          period = 300
          yAxis  = { left = { min = 0, max = 100 } }
          metrics = [
            [{ id = "cpu", expression = "SELECT AVG(CPUUtilization) FROM SCHEMA(\"AWS/EC2\", InstanceId) GROUP BY InstanceId" }],
          ]
        }
      },
      # requests, app errors and response time in the selected time range
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title                = "Traffic in the time range"
          region               = local.region
          view                 = "singleValue"
          setPeriodToTimeRange = true
          metrics = [
            ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", local.alb, { label = "Requests", stat = "Sum" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", "LoadBalancer", local.alb, { label = "5XX from the app", stat = "Sum", color = "#d62728" }],
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.alb, { label = "Avg response (s)", stat = "Average" }],
          ]
        }
      },
      # share of 2XX / 4XX / 5XX responses (4XX is mostly bots)
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title                = "Succeeding or failing?"
          region               = local.region
          view                 = "pie"
          setPeriodToTimeRange = true
          stat                 = "Sum"
          metrics = [
            ["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count", "LoadBalancer", local.alb, { label = "2XX ok", color = "#2ca02c" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_4XX_Count", "LoadBalancer", local.alb, { label = "4XX client error", color = "#ff7f0e" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", "LoadBalancer", local.alb, { label = "5XX from the app", color = "#d62728" }],
            ["AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count", "LoadBalancer", local.alb, { label = "5XX from the load balancer", color = "#9467bd" }],
          ]
        }
      },
      # scans by verdict, from the app's "scan verdict=..." log lines
      {
        type   = "log"
        width  = 8
        height = 6
        properties = {
          title  = "Scans by verdict"
          region = local.region
          view   = "pie"
          query  = "${local.parse_scan} | stats count(*) as scans by verdict"
        }
      },
      # scans per instance, shows the load balancer splitting the work
      {
        type   = "log"
        width  = 8
        height = 6
        properties = {
          title  = "Scans per instance"
          region = local.region
          view   = "bar"
          query  = "${local.parse_scan} | stats count(*) as scans by instance"
        }
      },
      # error, warning and traceback lines from the app
      {
        type   = "log"
        width  = 16
        height = 6
        properties = {
          title  = "Errors and warnings"
          region = local.region
          view   = "table"
          query  = "${local.logs} | fields @timestamp, @logStream, @message | filter @message like /(?i)error|warning|exception|traceback/ | sort @timestamp desc | limit 20"
        }
      },
      # latest app logs without the /health checks
      {
        type   = "log"
        width  = 24
        height = 6
        properties = {
          title  = "App logs"
          region = local.region
          view   = "table"
          query  = "${local.logs} | fields @timestamp, @logStream, @message | filter @message not like \"GET /health\" | sort @timestamp desc | limit 20"
        }
      },
    ]
  })
}

resource "aws_cloudwatch_metric_alarm" "unhealthy" {
  alarm_name          = "${local.name}-unhealthy"
  alarm_description   = "Fewer than ${local.instances} healthy instances. The Auto Scaling group replaces the failed one in about 4 minutes. If it stays in ALARM, check the target group health reason and docker logs (Session Manager)."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HealthyHostCount"
  dimensions          = { TargetGroup = local.tg, LoadBalancer = local.alb }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 2
  threshold           = local.instances
  comparison_operator = "LessThanThreshold"
  alarm_actions       = [data.aws_sns_topic.alerts.arn]
  ok_actions          = [data.aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${local.name}-5xx"
  alarm_description   = "5 or more 5XX errors from the app in 5 minutes. Often RDS is down: scans still work, the history fails. Check the Errors and warnings widget and RDS."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HTTPCode_Target_5XX_Count"
  dimensions          = { LoadBalancer = local.alb }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  # no data means no errors
  treat_missing_data = "notBreaching"
  alarm_actions      = [data.aws_sns_topic.alerts.arn]
}
