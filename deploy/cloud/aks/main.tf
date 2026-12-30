# A throwaway AKS cluster to test DiamondKube on. See ../README.md.
# Credentials come from your environment (az login), never from here.

variable "prefix" {
  description = "A prefix for the resource group and cluster. Names stay under this."
  type        = string
  default     = "dk-test"
}

variable "region" {
  description = "A region near you."
  type        = string
  default     = "eastus"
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
  description = "The VM size of the worker nodes."
  type        = string
  default     = "Standard_D2s_v5"
}

terraform {
  required_version = ">= 1.10"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
}

resource "azurerm_resource_group" "test" {
  name     = "${var.prefix}-rg"
  location = var.region
}

resource "azurerm_kubernetes_cluster" "test" {
  name                = var.prefix
  location            = azurerm_resource_group.test.location
  resource_group_name = azurerm_resource_group.test.name
  dns_prefix          = var.prefix

  # A system-assigned identity only, and no add-ons: as plain as AKS allows,
  # so the network is the one DiamondKube's tests must cope with.
  default_node_pool {
    name       = "default"
    node_count = var.nodes
    vm_size    = var.node_size
  }

  identity {
    type = "SystemAssigned"
  }

  oms_agent {
    # Azure puts this on by default; it's the provider's own monitoring, not ours.
    log_analytics_workspace_id = azurerm_log_analytics_workspace.test.id
  }

  tags = { Project = "diamondkube-test" }
}

resource "azurerm_log_analytics_workspace" "test" {
  name                = "${var.prefix}-logs"
  location            = azurerm_resource_group.test.location
  resource_group_name = azurerm_resource_group.test.name
  sku                 = "PerGB2018"
  retention_in_days   = 30 # the smallest Azure keeps; a test cluster logs little anyway
}

output "kubeconfig" {
  value = "az aks get-credentials --resource-group ${azurerm_resource_group.test.name} --name ${var.prefix}"
}

output "control_plane_range" {
  description = "Name this in DiamondKube's step 4, under 'Where Kubernetes answers'. AKS serves the API from its own range; find it with: kubectl get endpoints -n default kubernetes -o wide"
  value       = "kubectl get endpoints -n default kubernetes -o wide"
}

output "cost_warning" {
  value = "This cluster bills while it runs. terraform destroy when you're done."
}