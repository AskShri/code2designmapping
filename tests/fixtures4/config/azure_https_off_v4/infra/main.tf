# azurerm v4 name of the same flag, plus a legacy minimum TLS version
resource "azurerm_storage_account" "uploads" {
  name                       = "uploadsacct"
  resource_group_name        = "rg"
  location                   = "westeurope"
  account_tier               = "Standard"
  account_replication_type   = "LRS"
  https_traffic_only_enabled = false
  min_tls_version            = "TLS1_0"
}
