resource "aws_cloudwatch_log_group" "app" {
  name              = "/${local.name}/app"
  retention_in_days = 7
}

# made in bootstrap/
data "aws_sns_topic" "alerts" {
  name = "${local.name}-alerts"
}

locals {
  alb    = aws_lb.app.arn_suffix
  tg     = aws_lb_target_group.app.arn_suffix
  asg    = aws_autoscaling_group.app.name
  notify = [data.aws_sns_topic.alerts.arn]
  db     = aws_db_instance.main.identifier
  # phishing-detector-001
  cache = tolist(aws_elasticache_replication_group.main.member_clusters)[0]

  logs          = "SOURCE '${aws_cloudwatch_log_group.app.name}'"
  parse_scan    = "${local.logs} | parse @message \"verdict=* score=* served_by=* (*)\" as verdict, score, instance, az | filter ispresent(verdict)"
  parse_request = "${local.logs} | parse @message \"request method=* path=* status=* ms=*\" as method, path, status, ms | filter ispresent(ms)"

  # two severity levels for healthy capacity %: warning when any instance is down (e.g. 1/2 = 50%),
  # critical when under half of desired capacity is healthy (e.g. 0/2 = 0%)
  health_alarms = {
    warning = {
      name        = "${local.name}-unhealthy-warning"
      threshold   = 100
      description = "[ORANGE / WARNING] Fewer than 100% of desired instances are healthy  for 2 minutes. The Auto Scaling group replaces the failed one in about 4 minutes (its email says which one and why). If it stays in ALARM, check the target group health reason and docker logs (Session Manager)."
    }
    critical = {
      name        = "${local.name}-unhealthy-critical"
      threshold   = 50
      description = "[RED / CRITICAL] Fewer than 50% of desired instances are healthy  for 2 minutes. Check the target group health reason, Auto Scaling emails and docker logs (Session Manager)."
    }
  }
}

# a scan still returns 200 when the database is down, so the ALB doesn't see it: count the app's log lines instead
resource "aws_cloudwatch_log_metric_filter" "db_errors" {
  name           = "db-errors"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "?\"could not save the scan\" ?\"could not read the history\""

  metric_transformation {
    name      = "DbErrors"
    namespace = local.name
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "cache_errors" {
  name           = "cache-errors"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "\"cache unavailable\""

  metric_transformation {
    name      = "CacheErrors"
    namespace = local.name
    value     = "1"
  }
}

# db-errors needs traffic; RDS emails its own outages even when nobody uses the site
resource "aws_db_event_subscription" "main" {
  name             = local.name
  sns_topic        = data.aws_sns_topic.alerts.arn
  source_type      = "db-instance"
  source_ids       = [aws_db_instance.main.identifier]
  event_categories = ["availability", "failure", "low storage", "maintenance", "notification"]
}

# an email within seconds when the ASG launches or replaces an instance, with the reason
# (the alarms wait for ALB metrics, which arrive 1-2 minutes late)
resource "aws_autoscaling_notification" "app" {
  group_names = [aws_autoscaling_group.app.name]
  topic_arn   = data.aws_sns_topic.alerts.arn
  notifications = [
    "autoscaling:EC2_INSTANCE_LAUNCH",
    "autoscaling:EC2_INSTANCE_TERMINATE",
    "autoscaling:EC2_INSTANCE_LAUNCH_ERROR",
  ]
}

# ---- alarms: each one emails when it fires and when it's OK again ----

resource "aws_cloudwatch_metric_alarm" "unhealthy" {
  for_each = local.health_alarms

  alarm_name          = each.value.name
  alarm_description   = each.value.description
  threshold           = each.value.threshold
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 2
  # no health data is treated as unhealthy
  treat_missing_data = "breaching"
  alarm_actions      = local.notify
  ok_actions         = local.notify

  # % of desired capacity instead of a raw host count, so thresholds hold if desired_capacity changes
  metric_query {
    id          = "pct"
    expression  = "100 * healthy / desired"
    label       = "Healthy %"
    return_data = true
  }

  metric_query {
    id = "healthy"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "HealthyHostCount"
      dimensions  = { TargetGroup = local.tg, LoadBalancer = local.alb }
      stat        = "Minimum"
      period      = 60
    }
  }

  metric_query {
    id = "desired"
    metric {
      namespace   = "AWS/AutoScaling"
      metric_name = "GroupDesiredCapacity"
      dimensions  = { AutoScalingGroupName = local.asg }
      stat        = "Maximum"
      period      = 60
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "cpu" {
  alarm_name        = "${local.name}-cpu-high"
  alarm_description = "An instance has been above 80% CPU for 5 minutes. If both are busy it's the load (check the requests widget): the fix is more or bigger instances. If only one is, that instance is stuck: check its docker logs (Session Manager)."
  namespace         = "AWS/EC2"
  metric_name       = "CPUUtilization"
  dimensions        = { AutoScalingGroupName = local.asg }
  # the busiest instance, an average would hide it
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 5
  threshold           = 80
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = local.notify
  ok_actions          = local.notify
}

resource "aws_cloudwatch_metric_alarm" "memory" {
  alarm_name          = "${local.name}-memory-high"
  alarm_description   = "An instance has been above 85% memory for 5 minutes (a t3.micro has 1 GB). Check the memory widget and `docker stats` (Session Manager). Fix: fewer uvicorn workers or a bigger instance."
  namespace           = "CWAgent"
  metric_name         = "mem_used_percent"
  dimensions          = { AutoScalingGroupName = local.asg }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 5
  threshold           = 85
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = local.notify
  ok_actions          = local.notify
}

resource "aws_cloudwatch_metric_alarm" "disk" {
  alarm_name          = "${local.name}-disk-high"
  alarm_description   = "An instance's root disk has been above 85% for 5 minutes. Check `df -h` and `docker system df` (Session Manager). Fix: `docker image prune` or a bigger volume."
  namespace           = "CWAgent"
  metric_name         = "disk_used_percent"
  dimensions          = { AutoScalingGroupName = local.asg }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 5
  threshold           = 85
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = local.notify
  ok_actions          = local.notify
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${local.name}-5xx-rate"
  alarm_description   = "Over 5% of requests got a 5XX in 2 of the last 3 minutes. From the app: often RDS is down (the history fails). From the load balancer (502/503/504): no healthy instance, or the app crashed mid-request. Check the Errors and warnings widget."
  threshold           = 5
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 3
  datapoints_to_alarm = 2
  # no requests means nothing failed
  treat_missing_data = "notBreaching"
  alarm_actions      = local.notify
  ok_actions         = local.notify

  # a % and not a count: 5 errors is a lot at 10 requests a minute and nothing at 1,000.
  # missing values count as 0 in metric math, so no errors gives 0 %
  metric_query {
    id          = "rate"
    expression  = "100 * (app5xx + lb5xx) / req"
    label       = "5XX %"
    return_data = true
  }

  metric_query {
    id = "req"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "RequestCount"
      dimensions  = { LoadBalancer = local.alb }
      stat        = "Sum"
      period      = 60
    }
  }

  metric_query {
    id = "app5xx"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "HTTPCode_Target_5XX_Count"
      dimensions  = { LoadBalancer = local.alb }
      stat        = "Sum"
      period      = 60
    }
  }

  metric_query {
    id = "lb5xx"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "HTTPCode_ELB_5XX_Count"
      dimensions  = { LoadBalancer = local.alb }
      stat        = "Sum"
      period      = 60
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "latency" {
  alarm_name          = "${local.name}-latency-p95"
  alarm_description   = "The slowest 5% of requests took over 1 s in 3 of the last 5 minutes (normal is about 25 ms). Check CPU, the Response time per endpoint widget and RDS."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "TargetResponseTime"
  dimensions          = { LoadBalancer = local.alb }
  extended_statistic  = "p95"
  period              = 60
  evaluation_periods  = 5
  datapoints_to_alarm = 3
  threshold           = 1
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  # with only a few requests the p95 is just the slowest one, so don't judge those minutes
  evaluate_low_sample_count_percentiles = "ignore"
  alarm_actions                         = local.notify
  ok_actions                            = local.notify
}

resource "aws_cloudwatch_metric_alarm" "db_errors" {
  alarm_name          = "${local.name}-db-errors"
  alarm_description   = "The app couldn't reach the database in the last 5 minutes. Scans still work (history_saved: false), so the 5XX alarm can stay quiet. Check the RDS status and the Errors and warnings widget."
  namespace           = local.name
  metric_name         = "DbErrors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  # the filter only sends data when it matches
  treat_missing_data = "notBreaching"
  alarm_actions      = local.notify
  ok_actions         = local.notify
}

# ---- dashboard ----

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = local.name

  dashboard_body = jsonencode({
    start = "-PT1H"
    widgets = [
      # every alarm and its state, the first thing to look at
      {
        type   = "alarm"
        width  = 24
        height = 3
        properties = {
          title = "Alarms"
          alarms = [
            aws_cloudwatch_metric_alarm.unhealthy["warning"].arn,
            aws_cloudwatch_metric_alarm.unhealthy["critical"].arn,
            aws_cloudwatch_metric_alarm.errors.arn,
            aws_cloudwatch_metric_alarm.latency.arn,
            aws_cloudwatch_metric_alarm.cpu.arn,
            aws_cloudwatch_metric_alarm.memory.arn,
            aws_cloudwatch_metric_alarm.disk.arn,
            aws_cloudwatch_metric_alarm.db_errors.arn,
          ]
        }
      },
      # Healthy % with the alarm lines, EC2 status check on the right
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title  = "Are the instances healthy?"
          region = local.region
          view   = "timeSeries"
          period = 60
          yAxis  = { left = { min = 0 }, right = { min = 0 } }
          annotations = { horizontal = [
            { label = "Warning", value = 100, color = "#ff7f0e" },
            { label = "Critical", value = 50, color = "#d62728" },
          ] }
          metrics = [
            ["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", local.tg, "LoadBalancer", local.alb, { id = "healthy", stat = "Minimum", visible = false }],
            ["AWS/AutoScaling", "GroupDesiredCapacity", "AutoScalingGroupName", local.asg, { id = "desired", stat = "Maximum", visible = false }],
            [{ id = "pct", expression = "100 * healthy / desired", label = "Healthy %", color = "#2ca02c" }],
            ["AWS/EC2", "StatusCheckFailed", "AutoScalingGroupName", local.asg, { label = "Status check failed", stat = "Maximum", color = "#9467bd", yAxis = "right" }],
          ]
        }
      },
      # one line per instance; a terminated one just stops, a new one (replacement, deploy) starts
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title       = "CPU % per instance"
          region      = local.region
          view        = "timeSeries"
          period      = 60
          yAxis       = { left = { min = 0, max = 100 } }
          annotations = { horizontal = [{ label = "Alarm", value = 80, color = "#d62728" }] }
          metrics = [
            # Metrics Insights returns only instances with data in the time range (SEARCH also lists old, empty ones)
            [{ id = "cpu", expression = "SELECT AVG(CPUUtilization) FROM SCHEMA(\"AWS/EC2\", InstanceId) GROUP BY InstanceId" }],
          ]
        }
      },
      # memory and disk from the CloudWatch agent, the fullest instance
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title       = "Memory and disk % (fullest instance)"
          region      = local.region
          view        = "timeSeries"
          stat        = "Maximum"
          period      = 60
          yAxis       = { left = { min = 0, max = 100 } }
          annotations = { horizontal = [{ label = "Alarm", value = 85, color = "#d62728" }] }
          metrics = [
            ["CWAgent", "mem_used_percent", "AutoScalingGroupName", local.asg, { label = "Memory" }],
            ["CWAgent", "disk_used_percent", "AutoScalingGroupName", local.asg, { label = "Disk /" }],
          ]
        }
      },
      # all requests, and how many each instance gets
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title  = "Requests per minute"
          region = local.region
          view   = "timeSeries"
          stat   = "Sum"
          period = 60
          metrics = [
            ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", local.alb, { label = "Requests" }],
            ["AWS/ApplicationELB", "RequestCountPerTarget", "TargetGroup", local.tg, "LoadBalancer", local.alb, { label = "Per instance" }],
          ]
        }
      },
      # requests, error rate and response time in the selected time range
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
            ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", local.alb, { id = "req", label = "Requests", stat = "Sum" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", "LoadBalancer", local.alb, { id = "app5xx", stat = "Sum", visible = false }],
            ["AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count", "LoadBalancer", local.alb, { id = "lb5xx", stat = "Sum", visible = false }],
            [{ id = "rate", expression = "100 * (app5xx + lb5xx) / req", label = "5XX %", color = "#d62728" }],
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.alb, { label = "p95 response", stat = "p95" }],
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
      # percentiles: the average hides the slow requests (the alarm is p95 > 1 s)
      {
        type   = "metric"
        width  = 8
        height = 6
        properties = {
          title       = "Response time (p95 alarm at 1 s)"
          region      = local.region
          view        = "timeSeries"
          period      = 60
          annotations = { horizontal = [{ label = "p95 alarm", value = 1, color = "#d62728" }] }
          metrics = [
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.alb, { label = "p50", stat = "p50" }],
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.alb, { label = "p95", stat = "p95" }],
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.alb, { label = "p99", stat = "p99" }],
          ]
        }
      },
      # from the app's "request method=..." log lines; ALB metrics aren't split by path
      {
        type   = "log"
        width  = 8
        height = 6
        properties = {
          title  = "Response time per endpoint (ms)"
          region = local.region
          view   = "table"
          query  = "${local.parse_request} | stats count(*) as requests, avg(ms) as avg_ms, pct(ms, 95) as p95_ms, max(ms) as max_ms by method, path | sort requests desc | limit 10"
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
      {
        type   = "metric"
        width  = 12
        height = 6
        properties = {
          title     = "Database (RDS)"
          region    = local.region
          view      = "singleValue"
          sparkline = true
          period    = 60
          metrics = [
            ["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", local.db, { label = "CPU %", stat = "Maximum" }],
            ["AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier", local.db, { label = "Connections", stat = "Maximum" }],
            ["AWS/RDS", "FreeStorageSpace", "DBInstanceIdentifier", local.db, { label = "Free storage (bytes)", stat = "Minimum" }],
          ]
        }
      },
      # hits are repeated emails, misses new ones
      {
        type   = "metric"
        width  = 12
        height = 6
        properties = {
          title  = "Cache hits, misses and errors per minute"
          region = local.region
          view   = "timeSeries"
          stat   = "Sum"
          period = 60
          metrics = [
            ["AWS/ElastiCache", "CacheHits", "CacheClusterId", local.cache, { label = "Hits (same email again)", color = "#2ca02c" }],
            ["AWS/ElastiCache", "CacheMisses", "CacheClusterId", local.cache, { label = "Misses (new email)", color = "#ff7f0e" }],
            [local.name, "CacheErrors", { label = "Errors (cache unavailable)", color = "#d62728" }],
          ]
        }
      },
      # latest app logs, one stream per instance
      {
        type   = "log"
        width  = 24
        height = 6
        properties = {
          title  = "App logs"
          region = local.region
          view   = "table"
          query  = "${local.logs} | fields @timestamp, @logStream, @message | sort @timestamp desc | limit 20"
        }
      },
    ]
  })
}
