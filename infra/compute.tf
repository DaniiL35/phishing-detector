# made in bootstrap/, so destroy keeps the images
data "aws_ecr_repository" "app" {
  name = "phishing-detector"
}

# default_tags don't reach ASG instances, so the launch template copies them
data "aws_default_tags" "current" {}

resource "aws_iam_role" "app" {
  # the terraform user can only manage phishing-detector-* roles
  name = "phishing-detector-app"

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
  name = "phishing-detector-app"
  role = aws_iam_role.app.name
}

resource "aws_launch_template" "app" {
  name = "phishing-detector"
  # latest amazon linux 2023 for arm, looked up at launch
  image_id      = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
  instance_type = "t4g.micro"

  iam_instance_profile {
    arn = aws_iam_instance_profile.app.arn
  }

  vpc_security_group_ids = [aws_security_group.app.id]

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
    image         = "${data.aws_ecr_repository.app.repository_url}:${var.image_tag}"
    log_group     = aws_cloudwatch_log_group.app.name
    db_host       = aws_db_instance.main.address
    db_name       = aws_db_instance.main.db_name
    db_secret_arn = aws_db_instance.main.master_user_secret[0].secret_arn
  }))

  tag_specifications {
    resource_type = "instance"
    tags          = merge(data.aws_default_tags.current.tags, { Name = "phishing-detector-app" })
  }
}

resource "aws_autoscaling_group" "app" {
  name = "phishing-detector"

  # nothing references these, but the instances need them at boot:
  # the NAT (internet), the listener (health checks) and their permissions
  depends_on = [
    module.vpc,
    aws_lb_listener.http,
    aws_iam_role_policy_attachment.app,
    aws_iam_role_policy.db_secret,
  ]

  min_size            = 2
  max_size            = 2
  desired_capacity    = 2
  vpc_zone_identifier = module.vpc.private_subnets
  target_group_arns   = [aws_lb_target_group.app.arn]

  # use the ALB health check, not only the EC2 one
  health_check_type         = "ELB"
  health_check_grace_period = 240
  # apply only finishes when both instances pass the ALB health check
  wait_for_elb_capacity = 2
  # a failed launch (e.g. no capacity in one AZ) is retried, don't stop the apply
  ignore_failed_scaling_activities = true

  launch_template {
    id      = aws_launch_template.app.id
    version = aws_launch_template.app.latest_version
  }

  instance_refresh {
    strategy = "Rolling"

    preferences {
      min_healthy_percentage = 50
    }
  }
}
