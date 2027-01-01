# tables.json is also read by a Go test, so the keys here cannot drift from the
# ones in the code.
locals {
  tables = jsondecode(file("${path.module}/tables.json"))
}

resource "aws_dynamodb_table" "valet" {
  for_each = local.tables

  name                        = each.key
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = each.value.key
  range_key                   = each.value.sort
  deletion_protection_enabled = var.deletion_protection

  dynamic "attribute" {
    for_each = toset(compact([each.value.key, each.value.sort, try(each.value.index.key, null), try(each.value.index.sort, null)]))
    content {
      name = attribute.value
      type = "S"
    }
  }

  dynamic "global_secondary_index" {
    for_each = each.value.index == null ? [] : [each.value.index]
    content {
      name            = global_secondary_index.value.name
      projection_type = "ALL"
      key_schema {
        attribute_name = global_secondary_index.value.key
        key_type       = "HASH"
      }
      key_schema {
        attribute_name = global_secondary_index.value.sort
        key_type       = "RANGE"
      }
    }
  }

  dynamic "ttl" {
    for_each = each.value.ttl ? [1] : []
    content {
      attribute_name = "expires_at"
      enabled        = true
    }
  }

  # A mistake in these tables would cost real work, so they can be restored to
  # any second of the last 35 days.
  point_in_time_recovery {
    enabled = each.value.backup
  }
}
