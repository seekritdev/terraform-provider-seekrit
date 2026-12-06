# A module declares which providers it needs, never how to configure them —
# credentials come from the root module's provider block.
# The 3.x provider supports ML-KEM-1024 creation and explicit legacy environments.
terraform {
  required_version = ">= 1.11.0"

  required_providers {
    seekrit = {
      source  = "seekritdev/seekrit"
      version = "~> 3.0"
    }
  }
}
