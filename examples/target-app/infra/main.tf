# Infraestrutura sintética insegura — somente fixture de demonstração.
resource "aws_security_group" "exemplo" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "exemplo" {
  acl = "public-read"
}
