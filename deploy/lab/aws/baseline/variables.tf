variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "alert_email" {
  description = "Receives the monthly budget alerts."
  type        = string
}

variable "monthly_budget_usd" {
  type    = number
  default = 30
}

variable "egress_cidr" {
  description = "Egress VPC with the allowlist proxy; must not overlap lab_cidr_range."
  type        = string
  default     = "10.99.0.0/24"
}

variable "lab_cidr_range" {
  description = "Range the per-run lab VPCs take their /24 from; the only clients of the proxy."
  type        = string
  default     = "10.77.0.0/16"
}

variable "egress_domains" {
  description = "The only destinations the proxy forwards to (Squid dstdomain)."
  type        = list(string)
  default = [
    ".github.com", ".githubusercontent.com",
    "ports.ubuntu.com", "archive.ubuntu.com", "security.ubuntu.com",
    "proxy.golang.org", "sum.golang.org", "storage.googleapis.com",
    "static.rust-lang.org", "index.crates.io", "static.crates.io",
    "registry.k8s.io", ".pkg.dev", "registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com",
  ]
}
