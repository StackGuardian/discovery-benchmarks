// Cloud Inventory - Main Benchmark
// Aggregates all AWS resource inventory queries for comprehensive cloud discovery

// Master benchmark that includes all resource categories
benchmark "aws_full_inventory" {
  title       = "AWS Full Inventory"
  description = "Complete inventory of all AWS resources for infrastructure analysis"
  children = [
    benchmark.aws_network_inventory,
    benchmark.aws_compute_inventory,
    benchmark.aws_database_inventory,
    benchmark.aws_storage_inventory,
    benchmark.aws_iam_inventory,
    benchmark.aws_loadbalancer_inventory,
    benchmark.aws_serverless_inventory,
    benchmark.aws_containers_inventory,
    benchmark.aws_monitoring_inventory,
    benchmark.aws_cdn_dns_inventory,
    benchmark.aws_security_inventory,
    benchmark.aws_cicd_inventory,
    benchmark.aws_analytics_inventory,
    benchmark.aws_messaging_inventory,
    benchmark.aws_infrastructure_inventory
  ]
}

// Control to run all inventory queries and output as JSON
// This can be used with: powerpipe benchmark run benchmark.aws_full_inventory --output json --export output.json
