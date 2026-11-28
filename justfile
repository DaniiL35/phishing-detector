export AWS_PROFILE := "phish"

# image tag = the last commit that changed app/
tag := `git log -1 --format=%h -- app`
repo := `terraform -chdir=infra/bootstrap output -raw ecr_repository_url 2>/dev/null`

# show what apply would change
plan:
    terraform -chdir=infra plan -var image_tag={{ tag }}

# create or update the environment
apply:
    terraform -chdir=infra apply -var image_tag={{ tag }}

# create the state bucket and ECR, then connect infra/ to the bucket (once)
bootstrap:
    terraform -chdir=infra/bootstrap init
    terraform -chdir=infra/bootstrap apply
    terraform -chdir=infra init -backend-config="bucket=$(terraform -chdir=infra/bootstrap output -raw state_bucket)"

# build the image and push it to ECR
push:
    aws ecr get-login-password | docker login --username AWS --password-stdin $(echo {{ repo }} | cut -d/ -f1)
    docker build -t {{ repo }}:{{ tag }} app/
    docker push {{ repo }}:{{ tag }}

# delete the environment (bootstrap stays)
destroy:
    terraform -chdir=infra destroy -var image_tag={{ tag }}

# after destroy, this should print nothing
check-destroyed:
    aws resourcegroupstaggingapi get-resources --tag-filters Key=Stack,Values=main --query "ResourceTagMappingList[].ResourceARN" --output text
