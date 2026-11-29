# show what apply would change
plan:
    terraform -chdir=infra plan

# create or update the environment with the newest image in ECR
apply:
    terraform -chdir=infra apply -auto-approve

# create the state bucket and ECR, then connect infra/ to the bucket (once)
bootstrap:
    terraform -chdir=infra/bootstrap init
    terraform -chdir=infra/bootstrap apply -auto-approve
    terraform -chdir=infra init -backend-config="bucket=$(terraform -chdir=infra/bootstrap output -raw state_bucket)"

# build the image and push it to ECR
push:
    #!/usr/bin/env bash
    set -euo pipefail
    repo=$(terraform -chdir=infra/bootstrap output -raw ecr_repository_url)
    tag=$(git log -1 --format=%h -- app)
    aws ecr get-login-password | docker login --username AWS --password-stdin "${repo%%/*}"
    docker build -t "$repo:$tag" app/
    docker push "$repo:$tag"

# 2 minutes of scans through the load balancer, 20 at a time, then a count per status code
load:
    #!/usr/bin/env bash
    url=$(terraform -chdir=infra output -raw alb_url)/api/scan
    seq 20 | xargs -P 20 -I{} timeout 120 bash -c "while true; do curl -s -o /dev/null -w '%{http_code}\n' -F file=@app/samples/phish_01.eml $url; done" | sort | uniq -c

# delete the environment (bootstrap stays)
destroy:
    terraform -chdir=infra destroy -auto-approve

# delete the bootstrap too: state bucket, ECR, SNS topic (runs destroy first)
destroy-bootstrap: destroy
    terraform -chdir=infra/bootstrap destroy -auto-approve

# check nothing is left running after destroy
check-destroyed:
    @terraform -chdir=infra state list
    @aws ec2 describe-instances --filters Name=instance-state-name,Values=running,stopped --query "Reservations[].Instances[].InstanceId" --output text
    @aws ec2 describe-nat-gateways --filter Name=state,Values=available --query "NatGateways[].NatGatewayId" --output text
    @aws elbv2 describe-load-balancers --query "LoadBalancers[].LoadBalancerName" --output text
    @aws rds describe-db-instances --query "DBInstances[].DBInstanceIdentifier" --output text
    @aws elasticache describe-replication-groups --query "ReplicationGroups[].ReplicationGroupId" --output text
