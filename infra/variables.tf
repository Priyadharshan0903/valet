variable "domain" {
  description = "Domain you own, such as example.com. Valet is served at api.<domain>."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}$", var.domain))
    error_message = "Use a bare domain such as example.com, without https:// or a path."
  }
}

variable "alert_email" {
  description = "Address for alarms and the budget alert. AWS sends it a link to confirm."
  type        = string
}

variable "region" {
  description = "AWS region. valetctl signs for ap-south-1 unless VALET_AWS_REGION is set."
  type        = string
  default     = "ap-south-1"
}

variable "monthly_budget_usd" {
  description = "Monthly cost of the whole AWS account that triggers a mail."
  type        = number
  default     = 15
}

variable "throttle" {
  description = "Requests per second for the whole API. Valet has its own limit per client."
  type        = object({ rate = number, burst = number })
  default     = { rate = 20, burst = 40 }
}

variable "deletion_protection" {
  description = "Set to false only to tear everything down."
  type        = bool
  default     = true
}
