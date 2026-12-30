# A throwaway GKE cluster to test DiamondKube on. See ../README.md.
# Credentials come from your environment (gcloud application default), never from here.

variable "project" {
  description = "The Google project to make the cluster in. It needs the container API."
  type        = string
}

variable "region" {
  description = "A region near you. Regional clusters cost a little more but survive a zone loss, which is what DiamondKube's tests need."
  type        = string
  default     = "us-central1"
}

variable "nodes" {
  description = "How many worker nodes per zone. Three zones times this is the cluster's size."
  type        = number
  default     = 1
  validation {
    condition     = var.nodes >= 1 && var.nodes <= 2
    error_message = "One or two per zone. GKE's smallest sensible test cluster."
  }
}

variable "node_size" {
  description = "The machine type of the worker nodes."
  type        = string
  default     = "e2-standard-4"
}

terraform {
  required_version = ">= 1.10"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}

provider "google" {
  project = var.project
  region  = var.region
}

resource "google_container_cluster" "test" {
  name     = "dk-test"
  location = var.region

  # A plain cluster: no add-ons beyond what GKE insists on, so the network is
  # the one DiamondKube's tests must cope with.
  remove_default_node_pool = true
  initial_node_count       = 1

  deletion_protection = false # a test cluster must be destroyable in one command

  network    = "default"
  subnetwork = "default"

  ip_allocation_policy {} # GKE picks the ranges; the outputs print them for step 4
}

resource "google_container_node_pool" "test" {
  name           = "dk-test"
  cluster        = google_container_cluster.test.name
  node_count     = var.nodes * 3 # three zones
  node_locations = ["${var.region}-a", "${var.region}-b", "${var.region}-c"]

  node_config {
    machine_type = var.node_size
    # The default service account and no extra scopes: as plain as GKE allows.
  }
}

output "kubeconfig" {
  value = "gcloud container clusters get-credentials dk-test --region ${var.region} --project ${var.project}"
}

output "control_plane_ranges" {
  description = "Name these in DiamondKube's step 4, under 'Where Kubernetes answers'. GKE prints the master and pod ranges per cluster."
  value       = "kubectl get endpoints -n default kubernetes -o wide shows the API's address; the master range is in the cluster detail: gcloud container clusters describe dk-test --region ${var.region} --format='yaml(masterAuth, networkConfig)'"
}

output "cost_warning" {
  value = "This cluster bills while it runs. terraform destroy when you're done."
}