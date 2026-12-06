resource "aws_iam_policy" "too_open" {
  name = "spectra-open"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      # ruleid: aise.infra.terraform.iam-wildcard
      Action   = "*"
      # ruleid: aise.infra.terraform.iam-wildcard
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "list_style" {
  statement {
    effect = "Allow"
    # ruleid: aise.infra.terraform.iam-wildcard
    actions   = ["*"]
    # ruleid: aise.infra.terraform.iam-wildcard
    resources = ["*"]
  }
}
