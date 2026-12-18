# The only way out of a lab run: a Squid proxy with a domain allowlist in its own small VPC. Lab
# VPCs peer with it and route only to the proxy; they have no IGW or NAT of their own.

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

data "aws_prefix_list" "s3" {
  name = "com.amazonaws.${var.region}.s3"
}

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "egress" {
  cidr_block           = var.egress_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "ariguard-lab-egress" }
}

resource "aws_internet_gateway" "egress" {
  vpc_id = aws_vpc.egress.id
}

resource "aws_subnet" "egress" {
  vpc_id            = aws_vpc.egress.id
  cidr_block        = var.egress_cidr
  availability_zone = data.aws_availability_zones.available.names[0]
}

resource "aws_route_table" "egress" {
  vpc_id = aws_vpc.egress.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.egress.id
  }
}

resource "aws_route_table_association" "egress" {
  subnet_id      = aws_subnet.egress.id
  route_table_id = aws_route_table.egress.id
}

resource "aws_security_group" "proxy" {
  name   = "ariguard-lab-proxy"
  vpc_id = aws_vpc.egress.id

  ingress {
    description = "lab runs"
    from_port   = 3128
    to_port     = 3128
    protocol    = "tcp"
    cidr_blocks = [var.lab_cidr_range]
  }

  egress {
    description = "allowlisted destinations, enforced by Squid"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "proxy" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = "t4g.nano"
  subnet_id                   = aws_subnet.egress.id
  vpc_security_group_ids      = [aws_security_group.proxy.id]
  associate_public_ip_address = true

  root_block_device {
    encrypted = true
  }

  metadata_options {
    http_tokens = "required"
  }

  user_data = <<-EOT
    #!/bin/bash
    set -euo pipefail
    dnf install -y squid
    cat >/etc/squid/squid.conf <<'CONF'
    http_port 3128
    acl lab src ${var.lab_cidr_range}
    acl allowed dstdomain ${join(" ", var.egress_domains)}
    acl SSL_ports port 443
    acl CONNECT method CONNECT
    http_access deny CONNECT !SSL_ports
    http_access allow lab allowed
    http_access deny all
    CONF
    systemctl enable --now squid
  EOT

  tags = { Name = "ariguard-lab-proxy" }
}
