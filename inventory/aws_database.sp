// AWS Database Resources Inventory Queries
// Resources: RDS Instance, RDS Cluster, DB Subnet Group, DB Parameter Group,
//            DynamoDB Table, ElastiCache Cluster, ElastiCache Replication Group,
//            Redshift Cluster, DocumentDB Cluster

query "aws_db_instance_inventory" {
  sql = <<-EOQ
    select
      arn,
      db_instance_identifier as resource_id,
      db_instance_identifier as name,
      region,
      account_id,
      'aws' as cloud,
      'rds' as service,
      'aws_db_instance' as resource_type,
      tags,
      jsonb_build_object(
        'db_instance_identifier', db_instance_identifier,
        'class', class,
        'engine', engine,
        'engine_version', engine_version,
        'master_username', master_user_name,
        'db_name', db_name,
        'endpoint_address', endpoint_address,
        'endpoint_port', endpoint_port,
        'endpoint_hosted_zone_id', endpoint_hosted_zone_id,
        'allocated_storage', allocated_storage,
        'max_allocated_storage', max_allocated_storage,
        'storage_type', storage_type,
        'storage_encrypted', storage_encrypted,
        'kms_key_id', kms_key_id,
        'iops', iops,
        'storage_throughput', storage_throughput,
        'vpc_security_groups', vpc_security_groups,
        'db_subnet_group_name', db_subnet_group_name,
        'db_subnet_group_arn', db_subnet_group_arn,
        'db_subnet_group_description', db_subnet_group_description,
        'db_subnet_group_status', db_subnet_group_status,
        'availability_zone', availability_zone,
        'multi_az', multi_az,
        'publicly_accessible', publicly_accessible,
        'auto_minor_version_upgrade', auto_minor_version_upgrade,
        'backup_retention_period', backup_retention_period,
        'preferred_backup_window', preferred_backup_window,
        'preferred_maintenance_window', preferred_maintenance_window,
        'deletion_protection', deletion_protection,
        'status', status,
        'create_time', create_time,
        'latest_restorable_time', latest_restorable_time,
        'license_model', license_model,
        'option_group_memberships', option_group_memberships,
        'db_parameter_groups', db_parameter_groups,
        'read_replica_source_db_instance_identifier', read_replica_source_db_instance_identifier,
        'read_replica_db_instance_identifiers', read_replica_db_instance_identifiers,
        'replica_mode', replica_mode,
        'secondary_availability_zone', secondary_availability_zone,
        'performance_insights_enabled', performance_insights_enabled,
        'performance_insights_kms_key_id', performance_insights_kms_key_id,
        'performance_insights_retention_period', performance_insights_retention_period,
        'monitoring_interval', monitoring_interval,
        'monitoring_role_arn', monitoring_role_arn,
        'enhanced_monitoring_resource_arn', enhanced_monitoring_resource_arn,
        'enabled_cloudwatch_logs_exports', enabled_cloudwatch_logs_exports,
        'processor_features', processor_features,
        'copy_tags_to_snapshot', copy_tags_to_snapshot,
        'ca_certificate_identifier', ca_certificate_identifier,
        'iam_database_authentication_enabled', iam_database_authentication_enabled,
        'customer_owned_ip_enabled', customer_owned_ip_enabled,
        'port', port
      ) as attributes,
      jsonb_build_object(
        'db_subnet_group', case when db_subnet_group_name is not null then jsonb_build_object('type', 'aws_db_subnet_group', 'name', db_subnet_group_name) else null end,
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end,
        'monitoring_role', case when monitoring_role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', monitoring_role_arn) else null end
      ) as references
    from
      aws_rds_db_instance
    order by
      arn;
  EOQ
}

query "aws_rds_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      db_cluster_identifier as resource_id,
      db_cluster_identifier as name,
      region,
      account_id,
      'aws' as cloud,
      'rds' as service,
      'aws_rds_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'db_cluster_identifier', db_cluster_identifier,
        'database_name', database_name,
        'engine', engine,
        'engine_mode', engine_mode,
        'engine_version', engine_version,
        'master_username', master_user_name,
        'endpoint', endpoint,
        'port', port,
        'reader_endpoint', reader_endpoint,
        'custom_endpoints', custom_endpoints,
        'availability_zones', availability_zones,
        'multi_az', multi_az,
        'db_subnet_group', db_subnet_group,
        'vpc_security_groups', vpc_security_groups,
        'db_cluster_parameter_group', db_cluster_parameter_group,
        'storage_encrypted', storage_encrypted,
        'kms_key_id', kms_key_id,
        'allocated_storage', allocated_storage,
        'backup_retention_period', backup_retention_period,
        'preferred_backup_window', preferred_backup_window,
        'preferred_maintenance_window', preferred_maintenance_window,
        'deletion_protection', deletion_protection,
        'status', status,
        'create_time', create_time,
        'latest_restorable_time', latest_restorable_time,
        'members', members,
        'read_replica_identifiers', read_replica_identifiers,
        'iam_database_authentication_enabled', iam_database_authentication_enabled,
        'enabled_cloudwatch_logs_exports', enabled_cloudwatch_logs_exports,
        'copy_tags_to_snapshot', copy_tags_to_snapshot,
        'cross_account_clone', cross_account_clone,
        'http_endpoint_enabled', http_endpoint_enabled,
        'activity_stream_status', activity_stream_status,
        'activity_stream_kms_key_id', activity_stream_kms_key_id,
        'activity_stream_kinesis_stream_name', activity_stream_kinesis_stream_name,
        'activity_stream_mode', activity_stream_mode,
        'global_write_forwarding_status', global_write_forwarding_status,
        'global_write_forwarding_requested', global_write_forwarding_requested,
        'auto_minor_version_upgrade', auto_minor_version_upgrade,
        'serverless_v2_scaling_configuration', serverless_v2_scaling_configuration,
        'network_type', network_type,
        'performance_insights_enabled', performance_insights_enabled,
        'performance_insights_kms_key_id', performance_insights_kms_key_id,
        'performance_insights_retention_period', performance_insights_retention_period,
        'scaling_configuration_info', scaling_configuration_info,
        'capacity', capacity
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_rds_db_cluster
    order by
      arn;
  EOQ
}

query "aws_db_subnet_group_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'rds' as service,
      'aws_db_subnet_group' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'vpc_id', vpc_id,
        'subnets', subnets,
        'status', status,
        'supported_network_types', supported_network_types
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_rds_db_subnet_group
    order by
      arn;
  EOQ
}

query "aws_db_parameter_group_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'rds' as service,
      'aws_db_parameter_group' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'db_parameter_group_family', db_parameter_group_family,
        'parameters', parameters
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_rds_db_parameter_group
    order by
      arn;
  EOQ
}

query "aws_dynamodb_table_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'dynamodb' as service,
      'aws_dynamodb_table' as resource_type,
      tags,
      jsonb_build_object(
        'table_name', name,
        'table_id', table_id,
        'table_status', table_status,
        'table_class', table_class,
        'creation_date_time', creation_date_time,
        'key_schema', key_schema,
        'attribute_definitions', attribute_definitions,
        'billing_mode', billing_mode,
        'read_capacity', read_capacity,
        'write_capacity', write_capacity,
        'provisioned_throughput', provisioned_throughput,
        'item_count', item_count,
        'table_size_bytes', table_size_bytes,
        'global_secondary_indexes', global_secondary_indexes,
        'local_secondary_indexes', local_secondary_indexes,
        'stream_specification', stream_specification,
        'latest_stream_arn', latest_stream_arn,
        'latest_stream_label', latest_stream_label,
        'global_table_version', global_table_version,
        'replicas', replicas,
        'restore_summary', restore_summary,
        'sse_description', sse_description,
        'archival_summary', archival_summary,
        'continuous_backups_status', continuous_backups_status,
        'point_in_time_recovery_description', point_in_time_recovery_description,
        'deletion_protection_enabled', deletion_protection_enabled
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when sse_description ->> 'KMSMasterKeyArn' is not null then jsonb_build_object('type', 'aws_kms_key', 'arn', sse_description ->> 'KMSMasterKeyArn') else null end
      ) as references
    from
      aws_dynamodb_table
    order by
      arn;
  EOQ
}

query "aws_elasticache_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      cache_cluster_id as resource_id,
      cache_cluster_id as name,
      region,
      account_id,
      'aws' as cloud,
      'elasticache' as service,
      'aws_elasticache_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'cache_cluster_id', cache_cluster_id,
        'cache_cluster_status', cache_cluster_status,
        'engine', engine,
        'engine_version', engine_version,
        'cache_node_type', cache_node_type,
        'num_cache_nodes', num_cache_nodes,
        'preferred_availability_zone', preferred_availability_zone,
        'preferred_outpost_arn', preferred_outpost_arn,
        'cache_cluster_create_time', cache_cluster_create_time,
        'preferred_maintenance_window', preferred_maintenance_window,
        'cache_parameter_group', cache_parameter_group,
        'cache_subnet_group_name', cache_subnet_group_name,
        'cache_nodes', cache_nodes,
        'auto_minor_version_upgrade', auto_minor_version_upgrade,
        'security_groups', security_groups,
        'replication_group_id', replication_group_id,
        'snapshot_retention_limit', snapshot_retention_limit,
        'snapshot_window', snapshot_window,
        'auth_token_enabled', auth_token_enabled,
        'auth_token_last_modified_date', auth_token_last_modified_date,
        'transit_encryption_enabled', transit_encryption_enabled,
        'at_rest_encryption_enabled', at_rest_encryption_enabled,
        'configuration_endpoint', configuration_endpoint,
        'client_download_landing_page', client_download_landing_page,
        'notification_configuration', notification_configuration,
        'pending_modified_values', pending_modified_values,
        'log_delivery_configurations', log_delivery_configurations,
        'network_type', network_type,
        'ip_discovery', ip_discovery,
        'transit_encryption_mode', transit_encryption_mode
      ) as attributes,
      jsonb_build_object(
        'cache_subnet_group', case when cache_subnet_group_name is not null then jsonb_build_object('type', 'aws_elasticache_subnet_group', 'name', cache_subnet_group_name) else null end,
        'replication_group', case when replication_group_id is not null then jsonb_build_object('type', 'aws_elasticache_replication_group', 'id', replication_group_id) else null end
      ) as references
    from
      aws_elasticache_cluster
    order by
      arn;
  EOQ
}

query "aws_elasticache_replication_group_inventory" {
  sql = <<-EOQ
    select
      arn,
      replication_group_id as resource_id,
      replication_group_id as name,
      region,
      account_id,
      'aws' as cloud,
      'elasticache' as service,
      'aws_elasticache_replication_group' as resource_type,
      tags,
      jsonb_build_object(
        'replication_group_id', replication_group_id,
        'description', description,
        'status', status,
        'member_clusters', member_clusters,
        'node_groups', node_groups,
        'automatic_failover', automatic_failover,
        'multi_az', multi_az,
        'configuration_endpoint', configuration_endpoint,
        'snapshotting_cluster_id', snapshotting_cluster_id,
        'snapshot_retention_limit', snapshot_retention_limit,
        'snapshot_window', snapshot_window,
        'cache_node_type', cache_node_type,
        'auth_token_enabled', auth_token_enabled,
        'auth_token_last_modified_date', auth_token_last_modified_date,
        'transit_encryption_enabled', transit_encryption_enabled,
        'at_rest_encryption_enabled', at_rest_encryption_enabled,
        'kms_key_id', kms_key_id,
        'user_group_ids', user_group_ids,
        'log_delivery_configurations', log_delivery_configurations,
        'replication_group_create_time', replication_group_create_time,
        'global_replication_group_info', global_replication_group_info,
        'data_tiering', data_tiering,
        'auto_minor_version_upgrade', auto_minor_version_upgrade,
        'network_type', network_type,
        'ip_discovery', ip_discovery,
        'transit_encryption_mode', transit_encryption_mode,
        'cluster_mode', cluster_mode,
        'pending_modified_values', pending_modified_values
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_elasticache_replication_group
    order by
      arn;
  EOQ
}

query "aws_elasticache_subnet_group_inventory" {
  sql = <<-EOQ
    select
      arn,
      cache_subnet_group_name as resource_id,
      cache_subnet_group_name as name,
      region,
      account_id,
      'aws' as cloud,
      'elasticache' as service,
      'aws_elasticache_subnet_group' as resource_type,
      tags,
      jsonb_build_object(
        'cache_subnet_group_name', cache_subnet_group_name,
        'cache_subnet_group_description', cache_subnet_group_description,
        'vpc_id', vpc_id,
        'subnets', subnets,
        'supported_network_types', supported_network_types
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_elasticache_subnet_group
    order by
      arn;
  EOQ
}

query "aws_redshift_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      cluster_identifier as resource_id,
      cluster_identifier as name,
      region,
      account_id,
      'aws' as cloud,
      'redshift' as service,
      'aws_redshift_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'cluster_identifier', cluster_identifier,
        'node_type', node_type,
        'cluster_status', cluster_status,
        'cluster_availability_status', cluster_availability_status,
        'modify_status', modify_status,
        'master_username', master_username,
        'db_name', db_name,
        'endpoint', endpoint,
        'cluster_create_time', cluster_create_time,
        'automated_snapshot_retention_period', automated_snapshot_retention_period,
        'manual_snapshot_retention_period', manual_snapshot_retention_period,
        'cluster_security_groups', cluster_security_groups,
        'vpc_security_groups', vpc_security_groups,
        'cluster_parameter_groups', cluster_parameter_groups,
        'cluster_subnet_group_name', cluster_subnet_group_name,
        'vpc_id', vpc_id,
        'availability_zone', availability_zone,
        'preferred_maintenance_window', preferred_maintenance_window,
        'pending_modified_values', pending_modified_values,
        'cluster_version', cluster_version,
        'allow_version_upgrade', allow_version_upgrade,
        'number_of_nodes', number_of_nodes,
        'publicly_accessible', publicly_accessible,
        'encrypted', encrypted,
        'restore_status', restore_status,
        'data_transfer_progress', data_transfer_progress,
        'hsm_status', hsm_status,
        'cluster_snapshot_copy_status', cluster_snapshot_copy_status,
        'cluster_public_key', cluster_public_key,
        'cluster_nodes', cluster_nodes,
        'elastic_ip_status', elastic_ip_status,
        'cluster_revision_number', cluster_revision_number,
        'kms_key_id', kms_key_id,
        'enhanced_vpc_routing', enhanced_vpc_routing,
        'iam_roles', iam_roles,
        'pending_actions', pending_actions,
        'maintenance_track_name', maintenance_track_name,
        'elastic_resize_number_of_node_options', elastic_resize_number_of_node_options,
        'deferred_maintenance_windows', deferred_maintenance_windows,
        'snapshot_schedule_identifier', snapshot_schedule_identifier,
        'snapshot_schedule_state', snapshot_schedule_state,
        'expected_next_snapshot_schedule_time', expected_next_snapshot_schedule_time,
        'expected_next_snapshot_schedule_time_status', expected_next_snapshot_schedule_time_status,
        'next_maintenance_window_start_time', next_maintenance_window_start_time,
        'resize_info', resize_info,
        'availability_zone_relocation_status', availability_zone_relocation_status,
        'cluster_namespace_arn', cluster_namespace_arn,
        'total_storage_capacity_in_mega_bytes', total_storage_capacity_in_mega_bytes,
        'aqua_configuration', aqua_configuration,
        'default_iam_role_arn', default_iam_role_arn,
        'reserved_node_exchange_status', reserved_node_exchange_status,
        'custom_domain_name', custom_domain_name,
        'custom_domain_certificate_arn', custom_domain_certificate_arn,
        'custom_domain_certificate_expiry_date', custom_domain_certificate_expiry_date,
        'master_password_secret_arn', master_password_secret_arn,
        'master_password_secret_kms_key_id', master_password_secret_kms_key_id,
        'ip_address_type', ip_address_type,
        'multi_az', multi_az,
        'multi_az_secondary', multi_az_secondary
      ) as attributes,
      jsonb_build_object(
        'vpc_id', case when vpc_id is not null then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id) else null end,
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_redshift_cluster
    order by
      arn;
  EOQ
}

query "aws_docdb_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      db_cluster_identifier as resource_id,
      db_cluster_identifier as name,
      region,
      account_id,
      'aws' as cloud,
      'docdb' as service,
      'aws_docdb_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'db_cluster_identifier', db_cluster_identifier,
        'db_cluster_resource_id', db_cluster_resource_id,
        'status', status,
        'engine', engine,
        'engine_version', engine_version,
        'endpoint', endpoint,
        'reader_endpoint', reader_endpoint,
        'port', port,
        'master_user_name', master_user_name,
        'availability_zones', availability_zones,
        'multi_az', multi_az,
        'db_subnet_group', db_subnet_group,
        'vpc_security_groups', vpc_security_groups,
        'db_cluster_parameter_group', db_cluster_parameter_group,
        'storage_encrypted', storage_encrypted,
        'kms_key_id', kms_key_id,
        'storage_type', storage_type,
        'backup_retention_period', backup_retention_period,
        'preferred_backup_window', preferred_backup_window,
        'preferred_maintenance_window', preferred_maintenance_window,
        'deletion_protection', deletion_protection,
        'members', members,
        'enabled_cloudwatch_logs_exports', enabled_cloudwatch_logs_exports,
        'cluster_create_time', cluster_create_time,
        'earliest_restorable_time', earliest_restorable_time,
        'latest_restorable_time', latest_restorable_time,
        'associated_roles', associated_roles
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_docdb_cluster
    order by
      arn;
  EOQ
}

query "aws_neptune_db_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      db_cluster_identifier as resource_id,
      db_cluster_identifier as name,
      region,
      account_id,
      'aws' as cloud,
      'neptune' as service,
      'aws_neptune_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'db_cluster_identifier', db_cluster_identifier,
        'db_cluster_resource_id', db_cluster_resource_id,
        'status', status,
        'engine', engine,
        'engine_version', engine_version,
        'endpoint', endpoint,
        'reader_endpoint', reader_endpoint,
        'port', port,
        'database_name', database_name,
        'availability_zones', availability_zones,
        'multi_az', multi_az,
        'db_subnet_group', db_subnet_group,
        'vpc_security_groups', vpc_security_groups,
        'db_cluster_parameter_group', db_cluster_parameter_group,
        'storage_encrypted', storage_encrypted,
        'kms_key_id', kms_key_id,
        'storage_type', storage_type,
        'backup_retention_period', backup_retention_period,
        'preferred_backup_window', preferred_backup_window,
        'preferred_maintenance_window', preferred_maintenance_window,
        'deletion_protection', deletion_protection,
        'db_cluster_members', db_cluster_members,
        'iam_database_authentication_enabled', iam_database_authentication_enabled,
        'enabled_cloudwatch_logs_exports', enabled_cloudwatch_logs_exports,
        'cluster_create_time', cluster_create_time,
        'earliest_restorable_time', earliest_restorable_time,
        'latest_restorable_time', latest_restorable_time,
        'copy_tags_to_snapshot', copy_tags_to_snapshot,
        'cross_account_clone', cross_account_clone,
        'global_cluster_identifier', global_cluster_identifier,
        'serverless_v2_scaling_configuration', serverless_v2_scaling_configuration
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_neptune_db_cluster
    order by
      arn;
  EOQ
}

query "aws_memorydb_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'memorydb' as service,
      'aws_memorydb_cluster' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'status', status,
        'engine_version', engine_version,
        'engine_patch_version', engine_patch_version,
        'node_type', node_type,
        'number_of_shards', number_of_shards,
        'availability_mode', availability_mode,
        'cluster_endpoint', cluster_endpoint,
        'parameter_group_name', parameter_group_name,
        'parameter_group_status', parameter_group_status,
        'subnet_group_name', subnet_group_name,
        'security_groups', security_groups,
        'acl_name', acl_name,
        'kms_key_id', kms_key_id,
        'tls_enabled', tls_enabled,
        'data_tiering', data_tiering,
        'auto_minor_version_upgrade', auto_minor_version_upgrade,
        'maintenance_window', maintenance_window,
        'snapshot_retention_limit', snapshot_retention_limit,
        'snapshot_window', snapshot_window,
        'sns_topic_arn', sns_topic_arn,
        'sns_topic_status', sns_topic_status,
        'shards', shards,
        'pending_updates', pending_updates
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end,
        'sns_topic', case when sns_topic_arn is not null then jsonb_build_object('type', 'aws_sns_topic', 'arn', sns_topic_arn) else null end
      ) as references
    from
      aws_memorydb_cluster
    order by
      arn;
  EOQ
}

query "aws_rds_db_snapshot_inventory" {
  sql = <<-EOQ
    select
      arn,
      db_snapshot_identifier as resource_id,
      db_snapshot_identifier as name,
      region,
      account_id,
      'aws' as cloud,
      'rds' as service,
      'aws_db_snapshot' as resource_type,
      tags,
      jsonb_build_object(
        'db_snapshot_identifier', db_snapshot_identifier,
        'db_instance_identifier', db_instance_identifier,
        'type', type,
        'status', status,
        'engine', engine,
        'engine_version', engine_version,
        'allocated_storage', allocated_storage,
        'storage_type', storage_type,
        'iops', iops,
        'encrypted', encrypted,
        'kms_key_id', kms_key_id,
        'vpc_id', vpc_id,
        'availability_zone', availability_zone,
        'port', port,
        'license_model', license_model,
        'master_user_name', master_user_name,
        'option_group_name', option_group_name,
        'percent_progress', percent_progress,
        'create_time', create_time,
        'instance_create_time', instance_create_time,
        'snapshot_database_time', snapshot_database_time,
        'source_db_snapshot_identifier', source_db_snapshot_identifier,
        'source_region', source_region,
        'dbi_resource_id', dbi_resource_id,
        'iam_database_authentication_enabled', iam_database_authentication_enabled,
        'processor_features', processor_features,
        'db_snapshot_attributes', db_snapshot_attributes
      ) as attributes,
      jsonb_build_object(
        'db_instance', case when db_instance_identifier is not null then jsonb_build_object('type', 'aws_db_instance', 'id', db_instance_identifier) else null end,
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end,
        'vpc', case when vpc_id is not null then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id) else null end
      ) as references
    from
      aws_rds_db_snapshot
    where
      type = 'manual'  -- Only include manual snapshots, not automated ones
    order by
      arn;
  EOQ
}

query "aws_rds_db_cluster_snapshot_inventory" {
  sql = <<-EOQ
    select
      arn,
      db_cluster_snapshot_identifier as resource_id,
      db_cluster_snapshot_identifier as name,
      region,
      account_id,
      'aws' as cloud,
      'rds' as service,
      'aws_db_cluster_snapshot' as resource_type,
      tags,
      jsonb_build_object(
        'db_cluster_snapshot_identifier', db_cluster_snapshot_identifier,
        'db_cluster_identifier', db_cluster_identifier,
        'type', type,
        'status', status,
        'snapshot_type', snapshot_type,
        'engine', engine,
        'engine_mode', engine_mode,
        'engine_version', engine_version,
        'allocated_storage', allocated_storage,
        'storage_encrypted', storage_encrypted,
        'kms_key_id', kms_key_id,
        'vpc_id', vpc_id,
        'availability_zones', availability_zones,
        'port', port,
        'license_model', license_model,
        'master_user_name', master_user_name,
        'percent_progress', percent_progress,
        'create_time', create_time,
        'cluster_create_time', cluster_create_time,
        'source_db_cluster_snapshot_arn', source_db_cluster_snapshot_arn,
        'db_cluster_resource_id', db_cluster_resource_id,
        'iam_database_authentication_enabled', iam_database_authentication_enabled,
        'db_cluster_snapshot_attributes', db_cluster_snapshot_attributes
      ) as attributes,
      jsonb_build_object(
        'db_cluster', case when db_cluster_identifier is not null then jsonb_build_object('type', 'aws_rds_cluster', 'id', db_cluster_identifier) else null end,
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end,
        'vpc', case when vpc_id is not null then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id) else null end
      ) as references
    from
      aws_rds_db_cluster_snapshot
    where
      type = 'manual'  -- Only include manual snapshots, not automated ones
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_db_instance_inventory" {
  title = "AWS RDS DB Instance Inventory"
  query = query.aws_db_instance_inventory
}

control "aws_rds_cluster_inventory" {
  title = "AWS RDS Cluster Inventory"
  query = query.aws_rds_cluster_inventory
}

control "aws_db_subnet_group_inventory" {
  title = "AWS DB Subnet Group Inventory"
  query = query.aws_db_subnet_group_inventory
}

control "aws_db_parameter_group_inventory" {
  title = "AWS DB Parameter Group Inventory"
  query = query.aws_db_parameter_group_inventory
}

control "aws_dynamodb_table_inventory" {
  title = "AWS DynamoDB Table Inventory"
  query = query.aws_dynamodb_table_inventory
}

control "aws_elasticache_cluster_inventory" {
  title = "AWS ElastiCache Cluster Inventory"
  query = query.aws_elasticache_cluster_inventory
}

control "aws_elasticache_replication_group_inventory" {
  title = "AWS ElastiCache Replication Group Inventory"
  query = query.aws_elasticache_replication_group_inventory
}

control "aws_elasticache_subnet_group_inventory" {
  title = "AWS ElastiCache Subnet Group Inventory"
  query = query.aws_elasticache_subnet_group_inventory
}

control "aws_redshift_cluster_inventory" {
  title = "AWS Redshift Cluster Inventory"
  query = query.aws_redshift_cluster_inventory
}

control "aws_docdb_cluster_inventory" {
  title = "AWS DocumentDB Cluster Inventory"
  query = query.aws_docdb_cluster_inventory
}

control "aws_neptune_db_cluster_inventory" {
  title = "AWS Neptune DB Cluster Inventory"
  query = query.aws_neptune_db_cluster_inventory
}

control "aws_memorydb_cluster_inventory" {
  title = "AWS MemoryDB Cluster Inventory"
  query = query.aws_memorydb_cluster_inventory
}

control "aws_rds_db_snapshot_inventory" {
  title = "AWS RDS DB Snapshot Inventory"
  query = query.aws_rds_db_snapshot_inventory
}

control "aws_rds_db_cluster_snapshot_inventory" {
  title = "AWS RDS DB Cluster Snapshot Inventory"
  query = query.aws_rds_db_cluster_snapshot_inventory
}

// Benchmark grouping all database inventory queries
benchmark "aws_database_inventory" {
  title       = "AWS Database Inventory"
  description = "Complete inventory of AWS database resources"
  children = [
    control.aws_db_instance_inventory,
    control.aws_rds_cluster_inventory,
    control.aws_db_subnet_group_inventory,
    control.aws_db_parameter_group_inventory,
    control.aws_dynamodb_table_inventory,
    control.aws_elasticache_cluster_inventory,
    control.aws_elasticache_replication_group_inventory,
    control.aws_elasticache_subnet_group_inventory,
    control.aws_redshift_cluster_inventory,
    control.aws_docdb_cluster_inventory,
    control.aws_neptune_db_cluster_inventory,
    control.aws_memorydb_cluster_inventory,
    control.aws_rds_db_snapshot_inventory,
    control.aws_rds_db_cluster_snapshot_inventory
  ]
}
