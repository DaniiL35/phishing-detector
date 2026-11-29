# the newest image pushed to ECR (the repo is made in bootstrap/)
data "aws_ecr_image" "app" {
  repository_name = local.name
  most_recent     = true
}

# default_tags don't reach ASG instances, so the launch template copies them
data "aws_default_tags" "current" {}

resource "aws_iam_role" "app" {
  # the terraform user can only manage phishing-detector-* roles, so keep local.name
  name = "${local.name}-app"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "app" {
  for_each = toset([
    "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
    "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
  ])

  role       = aws_iam_role.app.name
  policy_arn = each.value
}

resource "aws_iam_role_policy" "db_secret" {
  name = "read-db-secret"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = aws_db_instance.main.master_user_secret[0].secret_arn
    }]
  })
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.name}-app"
  role = aws_iam_role.app.name
}

resource "aws_launch_template" "app" {
  name = local.name
  # latest amazon linux 2023
  image_id      = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
  instance_type = "t3.micro"

  iam_instance_profile {
    arn = aws_iam_instance_profile.app.arn
  }

  vpc_security_group_ids = [aws_security_group.app.id]

  # EC2 metrics every minute instead of every 5, so the CPU alarm reacts sooner
  monitoring {
    enabled = true
  }

  # imdsv2 only, hop limit 2 so the container can reach it
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
  }

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      encrypted = true
    }
  }

  user_data = base64encode(templatefile("${path.module}/user_data.sh.tftpl", {
    image         = data.aws_ecr_image.app.image_uri
    region        = local.region
    app_port      = local.app_port
    log_group     = aws_cloudwatch_log_group.app.name
    db_host       = aws_db_instance.main.address
    db_name       = aws_db_instance.main.db_name
    db_secret_arn = aws_db_instance.main.master_user_secret[0].secret_arn
    cache_host    = aws_elasticache_replication_group.main.primary_endpoint_address
  }))

  tag_specifications {
    resource_type = "instance"
    tags          = merge(data.aws_default_tags.current.tags, { Name = "${local.name}-app" })
  }
}

resource "aws_autoscaling_group" "app" {
  name = local.name

  # nothing references these, but the instances need them at boot:
  # the NAT (internet), the listener (health checks) and their permissions
  depends_on = [
    module.vpc,
    aws_lb_listener.http,
    aws_iam_role_policy_attachment.app,
    aws_iam_role_policy.db_secret,
  ]

  # always 2 instances; max 4 is only room for a deploy to start the new pair before stopping the old one
  desired_capacity    = local.instances
  min_size            = local.instances
  max_size            = local.instances * 2
  vpc_zone_identifier = module.vpc.private_subnets
  target_group_arns   = [aws_lb_target_group.app.arn]
  # expose GroupDesiredCapacity so the percentage health alarms divide by desired capacity
  enabled_metrics = ["GroupDesiredCapacity"]

  # use the ALB health check, not only the EC2 one
  health_check_type         = "ELB"
  health_check_grace_period = 240
  # apply only finishes when all instances pass the ALB health check
  wait_for_elb_capacity = local.instances
  # a failed launch (e.g. no capacity in one AZ) is retried, don't stop the apply
  ignore_failed_scaling_activities = true

  launch_template {
    id      = aws_launch_template.app.id
    version = aws_launch_template.app.latest_version
  }

  # a deploy launches the new instances first and removes the old ones once the new are healthy,
  # so capacity never drops (at 50% one instance served alone and the unhealthy alarm fired)
  instance_refresh {
    strategy = "Rolling"

    preferences {
      min_healthy_percentage = 100
      max_healthy_percentage = 200
    }
  }
}
