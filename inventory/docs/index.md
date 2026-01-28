# Cloud Inventory

Steampipe queries for comprehensive cloud resource inventory extraction, supporting graph building and Terraform code generation.

## Overview

This module provides inventory queries for AWS resources that extract:
- All resource attributes needed for infrastructure analysis
- Resource references and relationships for graph building
- Resource tags and metadata

## Supported Resources (~98 types)

### Networking (12 types) - `aws_network.sp`
- VPC, Subnet, Route Table, Internet Gateway, NAT Gateway
- Security Group, Network ACL, Elastic IP, VPC Endpoint
- VPC Peering Connection, Transit Gateway, Network Interface

### Compute (8 types) - `aws_compute.sp`
- EC2 Instance, Launch Template, Auto Scaling Group
- EBS Volume, AMI, Key Pair, Placement Group, EBS Snapshot

### Database (14 types) - `aws_database.sp`
- RDS Instance, RDS Cluster, DB Subnet Group, DB Parameter Group
- RDS Snapshot, RDS Cluster Snapshot
- DynamoDB Table, ElastiCache Cluster, ElastiCache Replication Group
- ElastiCache Subnet Group, Redshift Cluster
- DocumentDB Cluster, Neptune Cluster, MemoryDB Cluster

### Storage (5 types) - `aws_storage.sp`
- S3 Bucket, EFS File System, EFS Mount Target
- Backup Vault, Backup Plan

### IAM (5 types) - `aws_iam.sp`
- IAM Role, IAM Policy, IAM Instance Profile
- IAM User, IAM Group

### Load Balancing (4 types) - `aws_loadbalancer.sp`
- Application Load Balancer, Network Load Balancer
- Target Group, Listener

### Serverless (8 types) - `aws_serverless.sp`
- Lambda Function, Lambda Layer
- API Gateway REST API, API Gateway v2
- Step Functions State Machine, SNS Topic Subscription
- Cognito User Pool, Cognito Identity Pool

### Containers (5 types) - `aws_container.sp`
- ECS Cluster, ECS Service, ECS Task Definition
- ECR Repository, EKS Cluster

### Monitoring & Security (6 types) - `aws_monitoring.sp`
- CloudWatch Metric Alarm, KMS Key, Secrets Manager Secret
- SNS Topic, SQS Queue, Kinesis Stream

### CDN & DNS (3 types) - `aws_cdn_dns.sp`
- CloudFront Distribution, Route53 Zone, ACM Certificate

### Security Services (6 types) - `aws_security.sp`
- WAFv2 Web ACL, WAFv2 IP Set, WAFv2 Rule Group
- GuardDuty Detector, Security Hub Hub, Config Rule

### CI/CD (4 types) - `aws_cicd.sp`
- CodeBuild Project, CodePipeline Pipeline
- CodeDeploy Application, CloudFormation Stack

### Data & Analytics (8 types) - `aws_analytics.sp`
- Glue Catalog Database, Glue Crawler, Glue Job
- Athena Workgroup, OpenSearch Domain, MSK Cluster
- EMR Cluster, SageMaker Model

### Messaging & App Services (5 types) - `aws_messaging.sp`
- MQ Broker, SES Domain Identity, AppSync GraphQL API
- App Runner Service, Transfer Server

### Infrastructure (4 types) - `aws_infrastructure.sp`
- SSM Parameter, Elastic Beanstalk Application
- Elastic Beanstalk Environment, FSx File System

## Output Format

Each query returns resources in a standardized format:

```json
{
  "arn": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0abc123",
  "resource_id": "vpc-0abc123",
  "name": "main-vpc",
  "region": "us-east-1",
  "account_id": "123456789012",
  "cloud": "aws",
  "service": "vpc",
  "resource_type": "aws_vpc",
  "tags": { "Name": "main-vpc" },
  "attributes": { ... },
  "references": { ... }
}
```

## Usage

### Run full inventory
```bash
steampipe query "select * from aws_full_inventory"
```

### Run specific category
```bash
steampipe query "select * from aws_network_inventory"
```

### Export as JSON
```bash
steampipe check benchmark.aws_full_inventory --export json
```

## S3 Storage Structure

Inventory files are stored at:
```
s3://{bucket}/orgs/{org-id}/cloud-inventory/
├── aggregated/
│   └── {timestamp}_inventory.json
└── integrations/{integrationId}/{region}/
    └── {timestamp}_inventory.json
```

---

## Aggregated Inventory Schema

The aggregated inventory file combines resources from all integrations with deduplication.

### Top-Level Structure

```json
{
  "version": "1.0.0",
  "generated_at": "2024-01-15T10:30:00Z",
  "org_id": "/orgs/acme-corp/",
  "aggregation": {
    "source_integrations": [...],
    "total_before_dedup": 1500,
    "total_after_dedup": 1200,
    "duplicates_removed": 300
  },
  "overview": {
    "total_resources": 1200,
    "by_cloud": { "aws": 1200 },
    "by_resource_type": { "aws_vpc": 5, "aws_instance": 100, ... },
    "by_service": { "vpc": 50, "ec2": 150, "s3": 25, ... }
  },
  "resources": [...]
}
```

### Overview Fields: `by_resource_type` vs `by_service`

| Field | Description | Example Values |
|-------|-------------|----------------|
| `by_resource_type` | Terraform resource type - granular, 1:1 with Terraform resources | `aws_vpc`, `aws_instance`, `aws_s3_bucket` |
| `by_service` | AWS service category - logical grouping for organization | `vpc`, `ec2`, `s3`, `iam`, `lambda` |

**Key Differences:**

- **`resource_type`** = Terraform provider resource name (granular, specific)
- **`service`** = AWS service grouping (broader category)

**Examples:**

| resource_type | service | Description |
|---------------|---------|-------------|
| `aws_instance` | `ec2` | EC2 instances belong to EC2 service |
| `aws_ebs_volume` | `ec2` | EBS volumes also belong to EC2 service |
| `aws_security_group` | `vpc` | Security groups belong to VPC service |
| `aws_subnet` | `vpc` | Subnets belong to VPC service |
| `aws_db_instance` | `rds` | RDS instances belong to RDS service |
| `aws_rds_cluster` | `rds` | RDS clusters also belong to RDS service |
| `aws_lambda_function` | `lambda` | Lambda functions belong to Lambda service |

### Resource Structure

Each resource in the `resources` array has this structure:

```json
{
  "primary_id": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0abc123",
  "arn": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0abc123",
  "resource_type": "aws_vpc",
  "resource_id": "vpc-0abc123",
  "name": "main-vpc",
  "cloud": "aws",
  "account_id": "123456789012",
  "region": "us-east-1",
  "service": "vpc",
  "source_integration": {
    "integration_id": "/integrations/aws-prod/",
    "integration_name": "aws-prod",
    "discovered_at": "2024-01-15T10:30:00Z"
  },
  "tags": {
    "Name": "main-vpc",
    "Environment": "production"
  },
  "attributes": {
    "cidr_block": "10.0.0.0/16",
    "state": "available"
  },
  "references": {
    "vpc_id": {
      "type": "aws_vpc",
      "id": "vpc-0abc123"
    }
  }
}
```

### Resource Fields

| Field | Description |
|-------|-------------|
| `primary_id` | Primary identifier for deduplication (ARN for AWS) |
| `arn` | Amazon Resource Name |
| `resource_type` | Terraform resource type (e.g., `aws_vpc`, `aws_instance`) |
| `resource_id` | Cloud-native resource ID (e.g., `vpc-abc123`, `i-abc123`) |
| `name` | Human-readable name |
| `cloud` | Cloud provider (`aws`, `azure`, `gcp`) |
| `account_id` | AWS account ID |
| `region` | AWS region |
| `service` | AWS service category (e.g., `vpc`, `ec2`, `rds`) |
| `source_integration` | Which integration discovered this resource |
| `tags` | Resource tags from AWS |
| `attributes` | All resource-specific attributes |
| `references` | Links to related resources (vpc_id, role_arn, etc.) |

---

## Adding New Resource Types

This section explains how to add new AWS resource types to the inventory.

### Step 1: Identify the Steampipe Table

1. Find available tables: `steampipe query "select table_name from information_schema.tables where table_schema = 'aws'"`
2. Check table columns: `steampipe query "select column_name from information_schema.columns where table_name = 'aws_YOUR_TABLE'"`

### Step 2: Create the Inventory Query

Add a query to the appropriate `.sp` file (or create a new one). Follow this template:

```hcl
query "aws_RESOURCE_inventory" {
  sql = <<-EOQ
    select
      -- REQUIRED: Primary identifier (usually ARN)
      arn,

      -- REQUIRED: Unique resource ID for this resource type
      RESOURCE_ID_COLUMN as resource_id,

      -- REQUIRED: Human-readable name
      name as name,
      -- OR: coalesce(tags ->> 'Name', title) as name,

      -- REQUIRED: Location
      region,
      account_id,

      -- REQUIRED: Classification
      'aws' as cloud,
      'SERVICE_NAME' as service,
      'aws_terraform_resource_type' as resource_type,

      -- REQUIRED: Tags (use '{}'::jsonb if table has no tags)
      tags,
      -- OR: '{}'::jsonb as tags,

      -- REQUIRED: All resource attributes
      jsonb_build_object(
        'attribute_name', column_name,
        -- Add all important attributes here
      ) as attributes,

      -- REQUIRED: References to other resources
      jsonb_build_object(
        'vpc_id', case when vpc_id is not null
          then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
          else null end,
        -- Add all references here
      ) as references
      -- OR: '{}'::jsonb as references  (if no references)

    from
      aws_TABLE_NAME
    order by
      arn;
  EOQ
}
```

### Step 3: Add to Benchmark

Add the new query to the benchmark's `children` array at the bottom of the file:

```hcl
benchmark "aws_CATEGORY_inventory" {
  title       = "AWS Category Inventory"
  description = "Complete inventory of AWS category resources"
  children = [
    query.aws_existing_inventory,
    query.aws_NEW_RESOURCE_inventory,  // Add here
  ]
}
```

### Step 4: Validate the Query

Test your query to ensure it works:

```bash
# Check the query runs without errors
steampipe query "select * from aws_TABLE_NAME limit 1"

# Verify column names exist
steampipe query "select column_name from information_schema.columns where table_name = 'aws_TABLE_NAME'"
```

### Query Structure Guidelines

| Column | Purpose | Notes |
|--------|---------|-------|
| `arn` | Primary identifier for deduplication | Use standard ARN or construct one |
| `resource_id` | Cloud-native unique ID | e.g., `vpc-abc123`, `i-abc123` |
| `name` | Human-readable name | Use tags['Name'] or title as fallback |
| `region` / `account_id` | Location identifiers | Usually from table directly |
| `cloud` | Cloud provider | Always `'aws'` for AWS |
| `service` | Service name | e.g., `'ec2'`, `'rds'`, `'lambda'` |
| `resource_type` | Terraform resource type | e.g., `'aws_instance'`, `'aws_vpc'` |
| `tags` | Resource tags | Use `'{}'::jsonb` if no tags column |
| `attributes` | All resource attributes | Include everything useful for analysis |
| `references` | Links to other resources | vpc_id, subnet_id, role_arn, etc. |

### Reference Format

References should use this structure:

```hcl
jsonb_build_object(
  -- Simple reference
  'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id),

  -- Optional reference (use CASE WHEN)
  'kms_key', case when kms_key_arn is not null
    then jsonb_build_object('type', 'aws_kms_key', 'arn', kms_key_arn)
    else null end,

  -- ARN-based reference
  'role', jsonb_build_object('type', 'aws_iam_role', 'arn', role_arn),

  -- Array of references
  'security_groups', (
    select jsonb_agg(jsonb_build_object('type', 'aws_security_group', 'id', sg))
    from unnest(security_groups) as sg
  )
)
```

### Handling Tables Without ARN

If the table doesn't have an ARN column, construct one:

```sql
-- Standard ARN format
'arn:aws:SERVICE:' || region || ':' || account_id || ':RESOURCE_TYPE/' || resource_id as arn

-- Examples:
'arn:aws:apigateway:' || region || '::/restapis/' || id as arn
'arn:aws:athena:' || region || ':' || account_id || ':workgroup/' || name as arn
'arn:aws:cognito-identity:' || region || ':' || account_id || ':identitypool/' || identity_pool_id as arn
```

---

## Removing Resource Types

### Step 1: Remove from Benchmark

Remove the query reference from the benchmark's `children` array:

```hcl
benchmark "aws_CATEGORY_inventory" {
  children = [
    query.aws_existing_inventory,
    // query.aws_REMOVED_inventory,  // Remove this line
  ]
}
```

### Step 2: Remove the Query

Delete the entire query block:

```hcl
// DELETE THIS ENTIRE BLOCK
query "aws_REMOVED_inventory" {
  sql = <<-EOQ
    ...
  EOQ
}
```

### Step 3: Update Documentation

Update this `docs/index.md` file to remove the resource type from the supported resources list.

---

## Creating a New Category File

When adding a new category of resources:

### 1. Create the `.sp` File

```hcl
// AWS Category Resources Inventory Queries
// Resources: Resource1, Resource2, Resource3

query "aws_resource1_inventory" {
  // ... query definition
}

query "aws_resource2_inventory" {
  // ... query definition
}

// Benchmark grouping all category inventory queries
benchmark "aws_CATEGORY_inventory" {
  title       = "AWS Category Inventory"
  description = "Complete inventory of AWS category resources"
  children = [
    query.aws_resource1_inventory,
    query.aws_resource2_inventory,
  ]
}
```

### 2. Update Documentation

Add the new category to the "Supported Resources" section in this file.

---

## Architecture Notes

### Resource-Agnostic Processing

The inventory collection system (`cloud_inventory.py`) is **resource-agnostic**. It:
- Transforms Steampipe query output without knowing specific resource types
- Uses the standardized column format (arn, resource_id, attributes, references)
- Does not require code changes when adding/removing resource types

This means:
- **Adding resources**: Only requires changes to `.sp` files
- **Removing resources**: Only requires changes to `.sp` files
- **No Python code changes needed** for resource type modifications

### Deduplication

Resources are deduplicated by their primary identifier:
- **AWS**: ARN (Amazon Resource Name)
- **Azure**: Resource ID
- **GCP**: Self Link

### Multi-Cloud Support

The format is designed for multi-cloud. Each resource has a `cloud` field:
- `"aws"` for AWS resources
- `"azure"` for Azure resources (future)
- `"gcp"` for GCP resources (future)

---

## Troubleshooting

### Common Issues

**Query fails with "column does not exist"**
- Verify column names: `steampipe query "select column_name from information_schema.columns where table_name = 'aws_TABLE'"`
- Some tables have different column names than expected

**Empty results**
- Check if resources exist in your account
- Verify AWS credentials are configured
- Check region-specific resources

**ARN format incorrect**
- Check AWS documentation for the correct ARN format
- Different services have different ARN patterns

### Validating Columns

Before using a column in your query, verify it exists:

```bash
steampipe query "
  select column_name, data_type
  from information_schema.columns
  where table_name = 'aws_YOUR_TABLE'
  order by ordinal_position
"
```
