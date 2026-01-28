// AWS Storage Resources Inventory Queries
// Resources: S3 Bucket, S3 Bucket Policy, EFS File System, EFS Mount Target,
//            Backup Vault, Backup Plan

query "aws_s3_bucket_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      's3' as service,
      'aws_s3_bucket' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'creation_date', creation_date,
        'bucket_policy_is_public', bucket_policy_is_public,
        'block_public_acls', block_public_acls,
        'block_public_policy', block_public_policy,
        'ignore_public_acls', ignore_public_acls,
        'restrict_public_buckets', restrict_public_buckets,
        'event_notification_configuration', event_notification_configuration,
        'server_side_encryption_configuration', server_side_encryption_configuration,
        'acl', acl,
        'logging', logging,
        'lifecycle_rules', lifecycle_rules,
        'policy', policy,
        'replication', replication,
        'versioning_enabled', versioning_enabled,
        'versioning_mfa_delete', versioning_mfa_delete,
        'website_configuration', website_configuration,
        'object_lock_configuration', object_lock_configuration,
        'object_ownership_controls', object_ownership_controls
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_s3_bucket
    order by
      arn;
  EOQ
}

query "aws_efs_file_system_inventory" {
  sql = <<-EOQ
    select
      arn,
      file_system_id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'efs' as service,
      'aws_efs_file_system' as resource_type,
      tags,
      jsonb_build_object(
        'file_system_id', file_system_id,
        'name', name,
        'creation_token', creation_token,
        'owner_id', owner_id,
        'creation_time', creation_time,
        'life_cycle_state', life_cycle_state,
        'number_of_mount_targets', number_of_mount_targets,
        'size_in_bytes', size_in_bytes,
        'performance_mode', performance_mode,
        'encrypted', encrypted,
        'kms_key_id', kms_key_id,
        'throughput_mode', throughput_mode,
        'provisioned_throughput_in_mibps', provisioned_throughput_in_mibps,
        'availability_zone_name', availability_zone_name,
        'availability_zone_id', availability_zone_id,
        'automatic_backups', automatic_backups,
        'policy', policy,
        'lifecycle_policies', lifecycle_policies,
        'file_system_protection', file_system_protection
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_efs_file_system
    order by
      arn;
  EOQ
}

query "aws_efs_mount_target_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:elasticfilesystem:' || region || ':' || account_id || ':file-system/' || file_system_id || '/mount-target/' || mount_target_id as arn,
      mount_target_id as resource_id,
      mount_target_id as name,
      region,
      account_id,
      'aws' as cloud,
      'efs' as service,
      'aws_efs_mount_target' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'mount_target_id', mount_target_id,
        'file_system_id', file_system_id,
        'subnet_id', subnet_id,
        'ip_address', ip_address,
        'network_interface_id', network_interface_id,
        'availability_zone_id', availability_zone_id,
        'availability_zone_name', availability_zone_name,
        'life_cycle_state', life_cycle_state,
        'owner_id', owner_id,
        'vpc_id', vpc_id,
        'security_groups', security_groups
      ) as attributes,
      jsonb_build_object(
        'file_system', jsonb_build_object('type', 'aws_efs_file_system', 'id', file_system_id),
        'subnet', jsonb_build_object('type', 'aws_subnet', 'id', subnet_id),
        'vpc', case when vpc_id is not null then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id) else null end,
        'network_interface', case when network_interface_id is not null then jsonb_build_object('type', 'aws_network_interface', 'id', network_interface_id) else null end
      ) as references
    from
      aws_efs_mount_target
    order by
      mount_target_id;
  EOQ
}

query "aws_backup_vault_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'backup' as service,
      'aws_backup_vault' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'creation_date', creation_date,
        'creator_request_id', creator_request_id,
        'encryption_key_arn', encryption_key_arn,
        'lock_date', lock_date,
        'locked', locked,
        'max_retention_days', max_retention_days,
        'min_retention_days', min_retention_days,
        'number_of_recovery_points', number_of_recovery_points,
        'sns_topic_arn', sns_topic_arn,
        'policy', policy
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when encryption_key_arn is not null then jsonb_build_object('type', 'aws_kms_key', 'arn', encryption_key_arn) else null end,
        'sns_topic', case when sns_topic_arn is not null then jsonb_build_object('type', 'aws_sns_topic', 'arn', sns_topic_arn) else null end
      ) as references
    from
      aws_backup_vault
    order by
      arn;
  EOQ
}

query "aws_backup_plan_inventory" {
  sql = <<-EOQ
    select
      arn,
      backup_plan_id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'backup' as service,
      'aws_backup_plan' as resource_type,
      tags,
      jsonb_build_object(
        'backup_plan_id', backup_plan_id,
        'name', name,
        'version_id', version_id,
        'creation_date', creation_date,
        'creator_request_id', creator_request_id,
        'deletion_date', deletion_date,
        'last_execution_date', last_execution_date,
        'backup_plan', backup_plan,
        'advanced_backup_settings', advanced_backup_settings
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_backup_plan
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_s3_bucket_inventory" {
  title = "AWS S3 Bucket Inventory"
  query = query.aws_s3_bucket_inventory
}

control "aws_efs_file_system_inventory" {
  title = "AWS EFS File System Inventory"
  query = query.aws_efs_file_system_inventory
}

control "aws_efs_mount_target_inventory" {
  title = "AWS EFS Mount Target Inventory"
  query = query.aws_efs_mount_target_inventory
}

control "aws_backup_vault_inventory" {
  title = "AWS Backup Vault Inventory"
  query = query.aws_backup_vault_inventory
}

control "aws_backup_plan_inventory" {
  title = "AWS Backup Plan Inventory"
  query = query.aws_backup_plan_inventory
}

// Benchmark grouping all storage inventory queries
benchmark "aws_storage_inventory" {
  title       = "AWS Storage Inventory"
  description = "Complete inventory of AWS storage resources"
  children = [
    control.aws_s3_bucket_inventory,
    control.aws_efs_file_system_inventory,
    control.aws_efs_mount_target_inventory,
    control.aws_backup_vault_inventory,
    control.aws_backup_plan_inventory
  ]
}
