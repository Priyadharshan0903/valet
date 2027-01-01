# The master key. It never leaves KMS. Each secret has its own data key, and this
# key encrypts those (S2).
resource "aws_kms_key" "valet" {
  description             = "Valet: encrypts the data key of each secret"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.key.json
}

resource "aws_kms_alias" "valet" {
  name          = "alias/valet"
  target_key_id = aws_kms_key.valet.key_id
}

data "aws_iam_policy_document" "key" {
  # The account's admins can manage the key, but not decrypt with it. An admin
  # could still change this policy, which shows up in CloudTrail.
  statement {
    sid = "ManageButNotUse"
    actions = [
      "kms:CreateAlias", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*", "kms:Revoke*",
      "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource", "kms:UntagResource",
      "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    ]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  # Valet may use the key only with the encryption context that it always sends
  # (S3).
  statement {
    sid       = "ValetOnly"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.lambda.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:EncryptionContext:app"
      values   = ["valet"]
    }
  }
}
