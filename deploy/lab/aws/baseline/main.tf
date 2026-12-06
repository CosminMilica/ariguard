data "aws_caller_identity" "current" {}

locals {
  account = data.aws_caller_identity.current.account_id
  lab_tag = { "ariguard-lab" = "true" }
}

# --- artifacts: PoC sources and lab builds go in from outside, the node reads them via the S3 endpoint

resource "aws_s3_bucket" "artifacts" {
  bucket = "ariguard-lab-artifacts-${local.account}"
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# --- roles used inside a lab run

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

# The node runs the agent, kind and the scenarios: SSM for the shell, read-only artifacts.
resource "aws_iam_role" "node" {
  name               = "ariguard-lab-node"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "node_ssm" {
  role       = aws_iam_role.node.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "node_artifacts" {
  role = aws_iam_role.node.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]
    }]
  })
}

resource "aws_iam_instance_profile" "node" {
  name = "ariguard-lab-node"
  role = aws_iam_role.node.name
}

# The decoy is what an IMDS theft steals: valid credentials that are denied everything.
resource "aws_iam_role" "decoy" {
  name               = "ariguard-lab-decoy"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy" "decoy_deny" {
  role = aws_iam_role.decoy.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_instance_profile" "decoy" {
  name = "ariguard-lab-decoy"
  role = aws_iam_role.decoy.name
}

# CloudFormation creates and deletes every lab run with this role, so the reaper needs only
# DeleteStack.
resource "aws_iam_role" "stack" {
  name = "ariguard-lab-stack"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "cloudformation.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "stack" {
  role = aws_iam_role.stack.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ec2:*", Resource = "*" },
      { Effect = "Allow", Action = "ssm:GetParameters", Resource = "arn:aws:ssm:*::parameter/aws/service/*" },
      { Effect = "Allow", Action = "iam:PassRole", Resource = [aws_iam_role.node.arn, aws_iam_role.decoy.arn] },
    ]
  })
}

# --- reaper: deletes lab stacks and stray lab instances past ttl-expires

data "archive_file" "reaper" {
  type        = "zip"
  source_file = "${path.module}/../reaper/reaper.py"
  output_path = "${path.module}/.build/reaper.zip"
}

resource "aws_iam_role" "reaper" {
  name = "ariguard-lab-reaper"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "reaper_logs" {
  role       = aws_iam_role.reaper.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "reaper" {
  role = aws_iam_role.reaper.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["cloudformation:DescribeStacks", "ec2:DescribeInstances"], Resource = "*" },
      {
        Effect    = "Allow"
        Action    = "cloudformation:DeleteStack"
        Resource  = "*"
        Condition = { StringEquals = { "aws:ResourceTag/ariguard-lab" = "true" } }
      },
      {
        Effect    = "Allow"
        Action    = "ec2:TerminateInstances"
        Resource  = "*"
        Condition = { StringEquals = { "ec2:ResourceTag/ariguard-lab" = "true" } }
      },
    ]
  })
}

resource "aws_lambda_function" "reaper" {
  function_name    = "ariguard-lab-reaper"
  role             = aws_iam_role.reaper.arn
  runtime          = "python3.12"
  handler          = "reaper.handler"
  filename         = data.archive_file.reaper.output_path
  source_code_hash = data.archive_file.reaper.output_base64sha256
  timeout          = 60
}

resource "aws_cloudwatch_event_rule" "reaper" {
  name                = "ariguard-lab-reaper"
  schedule_expression = "rate(15 minutes)"
}

resource "aws_cloudwatch_event_target" "reaper" {
  rule = aws_cloudwatch_event_rule.reaper.name
  arn  = aws_lambda_function.reaper.arn
}

resource "aws_lambda_permission" "reaper" {
  statement_id  = "events"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.reaper.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.reaper.arn
}

# --- budget

resource "aws_budgets_budget" "lab" {
  name         = "ariguard-lab"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
