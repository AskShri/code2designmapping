# Azure Storage always encrypts at rest (SSE cannot be disabled).
# enable_https_traffic_only = false only allows cleartext HTTP transport (CWE-319).
resource "azurerm_storage_account" "uploads" {
  name                      = "uploadsacct"
  resource_group_name       = "rg"
  location                  = "westeurope"
  account_tier              = "Standard"
  account_replication_type  = "LRS"
  enable_https_traffic_only = false
}
