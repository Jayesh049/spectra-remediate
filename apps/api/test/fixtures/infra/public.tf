resource "aws_s3_bucket_acl" "public" {
  bucket = aws_s3_bucket.data.id
  # ruleid: aise.infra.terraform.public-acl
  acl    = "public-read"
}

resource "aws_security_group" "open" {
  # ruleid: aise.infra.terraform.public-acl
  cidr_blocks = ["0.0.0.0/0"]
}
