resource "aws_lb" "app" {
  name               = "phishing-detector"
  load_balancer_type = "application"
  subnets            = module.vpc.public_subnets
  security_groups    = [aws_security_group.alb.id]
}

resource "aws_lb_target_group" "app" {
  name     = "phishing-detector"
  port     = 8000
  protocol = "HTTP"
  vpc_id   = module.vpc.vpc_id

  # default is 300s, too slow for deploys
  deregistration_delay = 30

  # /health doesn't use the db, so a db problem doesn't take both instances down
  health_check {
    path                = "/health"
    interval            = 15
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
