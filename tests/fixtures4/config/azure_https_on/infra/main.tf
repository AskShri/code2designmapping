resource "azurerm_storage_account" "reports" {
  name                      = "reportsacct"
  resource_group_name       = "rg"
  location                  = "westeurope"
  account_tier              = "Standard"
  account_replication_type  = "LRS"
  enable_https_traffic_only = true
}
