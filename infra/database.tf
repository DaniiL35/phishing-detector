resource "aws_db_subnet_group" "main" {
  name       = "phishing-detector"
  subnet_ids = module.vpc.private_subnets
}

resource "aws_db_instance" "main" {
  identifier     = "phishing-detector"
  engine         = "postgres"
  engine_version = "18"
  instance_class = "db.t4g.micro"

  allocated_storage = 20
  storage_type      = "gp3"
  storage_encrypted = true

  db_name  = "phishing"
  username = "phish_admin"

  # rds makes the password and keeps it in secrets manager
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false

  # free plan allows max 1 day
  backup_retention_period = 1
  skip_final_snapshot     = true
}
