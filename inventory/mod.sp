mod "cloud_inventory" {
  title         = "Cloud Inventory"
  description   = "Steampipe queries for comprehensive cloud resource inventory extraction. Supports graph building and Terraform code generation."
  documentation = file("./docs/index.md")

  require {
    plugin "aws" {
      min_version = "0.100.0"
    }
  }
}
