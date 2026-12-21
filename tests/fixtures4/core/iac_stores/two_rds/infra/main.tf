resource "aws_db_instance" "orders" {
  identifier          = "orders-db"
  engine              = "postgres"
  storage_encrypted   = false
  publicly_accessible = true
}

resource "aws_db_instance" "audit" {
  identifier        = "audit-db"
  engine            = "postgres"
  storage_encrypted = true
}
