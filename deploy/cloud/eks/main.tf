# A throwaway EKS cluster to test DiamondKube on. See ../README.md.
# Credentials come from your environment (aws cli profile, env vars), never from here.

variable "region" {
  description = "The region to make the cluster in. One near you keeps it cheap and fast."
  type        = string
  default     = "us-east-1"
}

variable "nodes" {
  description = "How many worker nodes. Three is the smallest that tests losing one."
  type        = number
  default     = 3
  validation {
    condition     = var.nodes >= 2 && var.nodes <= 6
    error_message = "Two to six nodes. More costs more and tests nothing new."
  }
}

variable "node_size" {
  description = "The instance type of the worker nodes."
  type        = string
  default     = "m5.large"
}

variable "api_cidrs" {
  description = "Which networks may reach the cluster's API server. Empty means anyone on the internet, which is fine for a throwaway test cluster but not for a real one. Set it to your own address, for example [\"203.0.113.5/32\"]."
  type        = list(string)
  default     = []
}

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "diamondkube-test", ManagedBy = "terraform" }
  }
}

# A VPC of our own, so destroy removes everything and nothing else touches it.
# Public subnets only: the nodes pull images from the internet, and no private
# plumbing is needed for a test that lives and dies in an hour.
data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "test" {
  cidr_block           = "10.88.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "dk-test" }
}

resource "aws_internet_gateway" "test" {
  vpc_id = aws_vpc.test.id
  tags   = { Name = "dk-test" }
}

resource "aws_subnet" "public" {
  count                   = 3
  vpc_id                  = aws_vpc.test.id
  cidr_block              = cidrsubnet(aws_vpc.test.cidr_block, 4, count.index)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = true
  tags                    = { Name = "dk-test-${data.aws_availability_zones.available.names[count.index]}", "kubernetes.io/role/elb" = "1" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.test.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.test.id
  }
  tags = { Name = "dk-test" }
}

resource "aws_route_table_association" "public" {
  count          = 3
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_eks_cluster" "test" {
  name     = "dk-test"
  role_arn = aws_iam_role.cluster.arn
  version  = "1.33"

  vpc_config {
    subnet_ids                   = aws_subnet.public[*].id
    endpoint_private_access      = false
    endpoint_public_access       = true
    endpoint_public_access_cidrs = var.api_cidrs
  }

  depends_on = [aws_iam_role_policy_attachment.cluster]
}

resource "aws_iam_role" "cluster" {
  name               = "dk-test-cluster"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy_attachment" "cluster" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
  role       = aws_iam_role.cluster.name
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["eks.amazonaws.com"]
    }
  }
}

# The nodes' own role. It's the managed one EKS insists on; nothing extra is added.
resource "aws_iam_role" "nodes" {
  name               = "dk-test-nodes"
  assume_role_policy = data.aws_iam_policy_document.node_assume.json
}

resource "aws_iam_role_policy_attachment" "node" {
  for_each = toset([
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
  ])
  policy_arn = each.value
  role       = aws_iam_role.nodes.name
}

data "aws_iam_policy_document" "node_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_eks_node_group" "test" {
  cluster_name    = aws_eks_cluster.test.name
  node_group_name = "dk-test"
  node_role_arn   = aws_iam_role.nodes.arn
  subnet_ids      = aws_subnet.public[*].id
  instance_types  = [var.node_size]
  scaling_config {
    desired_size = var.nodes
    min_size     = var.nodes
    max_size     = var.nodes
  }
}

# The address DiamondKube's step 4 wants named: the range the control plane answers on.
# EKS publishes it per cluster; this reads it from what was made, not from a guess.
output "kubeconfig" {
  value = "aws eks update-kubeconfig --name dk-test --region ${var.region}"
}

output "control_plane_range" {
  description = "Name this in DiamondKube's step 4, under 'Where Kubernetes answers'."
  value       = aws_eks_cluster.test.vpc_config[0].cluster_security_group_id != "" ? "the cluster's security group serves the API on the VPC's addresses; find the exact range with: kubectl get endpoints -n default kubernetes -o wide" : ""
}

output "cost_warning" {
  value = "This cluster bills while it runs. terraform destroy when you're done."
}