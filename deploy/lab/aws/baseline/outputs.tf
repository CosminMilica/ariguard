# Parameters for deploy/lab/aws/lab-vpc.yaml (make lab-up reads them with tofu output -json).

output "artifact_bucket" { value = aws_s3_bucket.artifacts.bucket }
output "stack_role_arn" { value = aws_iam_role.stack.arn }
output "node_profile" { value = aws_iam_instance_profile.node.name }
output "decoy_profile" { value = aws_iam_instance_profile.decoy.name }
output "egress_vpc_id" { value = aws_vpc.egress.id }
output "egress_route_table_id" { value = aws_route_table.egress.id }
output "egress_cidr" { value = var.egress_cidr }
output "proxy_ip" { value = aws_instance.proxy.private_ip }
output "s3_prefix_list_id" { value = data.aws_prefix_list.s3.id }
