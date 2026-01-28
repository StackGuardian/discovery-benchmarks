// AWS Data & Analytics Resources Inventory Queries
// Resources: Glue Database, Glue Crawler, Glue Job, Athena Workgroup, OpenSearch Domain, MSK Cluster, EMR Cluster, SageMaker Model

query "aws_glue_catalog_database_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'glue' as service,
      'aws_glue_catalog_database' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'catalog_id', catalog_id,
        'description', description,
        'location_uri', location_uri,
        'parameters', parameters,
        'create_time', create_time,
        'create_table_default_permissions', create_table_default_permissions,
        'target_database', target_database,
        'federated_database', federated_database
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_glue_catalog_database
    order by
      arn;
  EOQ
}

query "aws_glue_crawler_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'glue' as service,
      'aws_glue_crawler' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'database_name', database_name,
        'description', description,
        'role', role,
        'state', state,
        'table_prefix', table_prefix,
        'targets', targets,
        'classifiers', classifiers,
        'configuration', configuration,
        'schedule', schedule,
        'schema_change_policy', schema_change_policy,
        'recrawl_behavior', recrawl_behavior,
        'crawler_lineage_settings', crawler_lineage_settings,
        'crawler_security_configuration', crawler_security_configuration,
        'lake_formation_configuration', lake_formation_configuration,
        'last_crawl', last_crawl,
        'creation_time', creation_time,
        'last_updated', last_updated,
        'version', version
      ) as attributes,
      jsonb_build_object(
        'role', case when role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', role) else null end,
        'database', case when database_name is not null then jsonb_build_object('type', 'aws_glue_catalog_database', 'name', database_name) else null end
      ) as references
    from
      aws_glue_crawler
    order by
      arn;
  EOQ
}

query "aws_glue_job_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'glue' as service,
      'aws_glue_job' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'role', role,
        'command', command,
        'glue_version', glue_version,
        'worker_type', worker_type,
        'number_of_workers', number_of_workers,
        'max_capacity', max_capacity,
        'max_retries', max_retries,
        'timeout', timeout,
        'execution_class', execution_class,
        'execution_property', execution_property,
        'default_arguments', default_arguments,
        'non_overridable_arguments', non_overridable_arguments,
        'connections', connections,
        'notification_property', notification_property,
        'security_configuration', security_configuration,
        'log_uri', log_uri,
        'code_gen_configuration_nodes', code_gen_configuration_nodes,
        'source_control_details', source_control_details,
        'job_bookmark', job_bookmark,
        'created_on', created_on,
        'last_modified_on', last_modified_on
      ) as attributes,
      jsonb_build_object(
        'role', case when role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', role) else null end
      ) as references
    from
      aws_glue_job
    order by
      arn;
  EOQ
}

query "aws_athena_workgroup_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:athena:' || region || ':' || account_id || ':workgroup/' || name as arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'athena' as service,
      'aws_athena_workgroup' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'state', state,
        'creation_time', creation_time,
        'output_location', output_location,
        'encryption_option', encryption_option,
        'result_configuration_kms_key', result_configuration_kms_key,
        'customer_content_kms_key', customer_content_kms_key,
        'enforce_workgroup_configuration', enforce_workgroup_configuration,
        'publish_cloudwatch_metrics_enabled', publish_cloudwatch_metrics_enabled,
        'bytes_scanned_cutoff_per_query', bytes_scanned_cutoff_per_query,
        'requester_pays_enabled', requester_pays_enabled,
        'execution_role', execution_role,
        'selected_engine_version', selected_engine_version,
        'effective_engine_version', effective_engine_version,
        'enable_minimum_encryption_configuration', enable_minimum_encryption_configuration
      ) as attributes,
      jsonb_build_object(
        'execution_role', case when execution_role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', execution_role) else null end,
        'kms_key', case when result_configuration_kms_key is not null then jsonb_build_object('type', 'aws_kms_key', 'arn', result_configuration_kms_key) else null end
      ) as references
    from
      aws_athena_workgroup
    order by
      name;
  EOQ
}

query "aws_opensearch_domain_inventory" {
  sql = <<-EOQ
    select
      arn,
      domain_name as resource_id,
      domain_name as name,
      region,
      account_id,
      'aws' as cloud,
      'opensearch' as service,
      'aws_opensearch_domain' as resource_type,
      tags,
      jsonb_build_object(
        'domain_name', domain_name,
        'domain_id', domain_id,
        'engine_version', engine_version,
        'engine_type', engine_type,
        'endpoint', endpoint,
        'endpoint_v2', endpoint_v2,
        'endpoints', endpoints,
        'processing', processing,
        'deleted', deleted,
        'created', created,
        'cluster_config', cluster_config,
        'ebs_options', ebs_options,
        'vpc_options', vpc_options,
        'cognito_options', cognito_options,
        'encryption_at_rest_options', encryption_at_rest_options,
        'node_to_node_encryption_options_enabled', node_to_node_encryption_options_enabled,
        'advanced_options', advanced_options,
        'advanced_security_options', advanced_security_options,
        'log_publishing_options', log_publishing_options,
        'domain_endpoint_options', domain_endpoint_options,
        'auto_tune_options', auto_tune_options,
        'off_peak_window_options', off_peak_window_options,
        'snapshot_options', snapshot_options,
        'access_policies', access_policies,
        'service_software_options', service_software_options,
        'ip_address_type', ip_address_type
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_opensearch_domain
    order by
      arn;
  EOQ
}

query "aws_msk_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      cluster_name as resource_id,
      cluster_name as name,
      region,
      account_id,
      'aws' as cloud,
      'msk' as service,
      'aws_msk_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'cluster_name', cluster_name,
        'cluster_type', cluster_type,
        'state', state,
        'state_info', state_info,
        'current_version', current_version,
        'creation_time', creation_time,
        'bootstrap_broker_string', bootstrap_broker_string,
        'bootstrap_broker_string_tls', bootstrap_broker_string_tls,
        'cluster_configuration', cluster_configuration,
        'provisioned', provisioned,
        'active_operation_arn', active_operation_arn,
        'cluster_operation', cluster_operation
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_msk_cluster
    order by
      arn;
  EOQ
}

query "aws_emr_cluster_inventory" {
  sql = <<-EOQ
    select
      cluster_arn as arn,
      id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'emr' as service,
      'aws_emr_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'id', id,
        'name', name,
        'state', state,
        'status', status,
        'release_label', release_label,
        'applications', applications,
        'configurations', configurations,
        'log_uri', log_uri,
        'log_encryption_kms_key_id', log_encryption_kms_key_id,
        'service_role', service_role,
        'auto_scaling_role', auto_scaling_role,
        'ec2_instance_attributes', ec2_instance_attributes,
        'instance_collection_type', instance_collection_type,
        'custom_ami_id', custom_ami_id,
        'ebs_root_volume_size', ebs_root_volume_size,
        'ebs_root_volume_iops', ebs_root_volume_iops,
        'ebs_root_volume_throughput', ebs_root_volume_throughput,
        'scale_down_behavior', scale_down_behavior,
        'step_concurrency_level', step_concurrency_level,
        'termination_protected', termination_protected,
        'auto_terminate', auto_terminate,
        'visible_to_all_users', visible_to_all_users,
        'normalized_instance_hours', normalized_instance_hours,
        'master_public_dns_name', master_public_dns_name,
        'security_configuration', security_configuration,
        'kerberos_attributes', kerberos_attributes,
        'placement_groups', placement_groups,
        'os_release_label', os_release_label,
        'unhealthy_node_replacement', unhealthy_node_replacement
      ) as attributes,
      jsonb_build_object(
        'service_role', case when service_role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', service_role) else null end,
        'auto_scaling_role', case when auto_scaling_role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', auto_scaling_role) else null end,
        'log_encryption_kms_key', case when log_encryption_kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', log_encryption_kms_key_id) else null end
      ) as references
    from
      aws_emr_cluster
    order by
      cluster_arn;
  EOQ
}

query "aws_sagemaker_model_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'sagemaker' as service,
      'aws_sagemaker_model' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'creation_time', creation_time,
        'execution_role_arn', execution_role_arn,
        'primary_container', primary_container,
        'containers', containers,
        'vpc_config', vpc_config,
        'inference_execution_config', inference_execution_config,
        'enable_network_isolation', enable_network_isolation,
        'deployment_recommendation', deployment_recommendation
      ) as attributes,
      jsonb_build_object(
        'execution_role', case when execution_role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', execution_role_arn) else null end
      ) as references
    from
      aws_sagemaker_model
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_glue_catalog_database_inventory" {
  title = "AWS Glue Catalog Database Inventory"
  query = query.aws_glue_catalog_database_inventory
}

control "aws_glue_crawler_inventory" {
  title = "AWS Glue Crawler Inventory"
  query = query.aws_glue_crawler_inventory
}

control "aws_glue_job_inventory" {
  title = "AWS Glue Job Inventory"
  query = query.aws_glue_job_inventory
}

control "aws_athena_workgroup_inventory" {
  title = "AWS Athena Workgroup Inventory"
  query = query.aws_athena_workgroup_inventory
}

control "aws_opensearch_domain_inventory" {
  title = "AWS OpenSearch Domain Inventory"
  query = query.aws_opensearch_domain_inventory
}

control "aws_msk_cluster_inventory" {
  title = "AWS MSK Cluster Inventory"
  query = query.aws_msk_cluster_inventory
}

control "aws_emr_cluster_inventory" {
  title = "AWS EMR Cluster Inventory"
  query = query.aws_emr_cluster_inventory
}

control "aws_sagemaker_model_inventory" {
  title = "AWS SageMaker Model Inventory"
  query = query.aws_sagemaker_model_inventory
}

// Benchmark grouping all analytics inventory queries
benchmark "aws_analytics_inventory" {
  title       = "AWS Data & Analytics Inventory"
  description = "Complete inventory of AWS data and analytics resources"
  children = [
    control.aws_glue_catalog_database_inventory,
    control.aws_glue_crawler_inventory,
    control.aws_glue_job_inventory,
    control.aws_athena_workgroup_inventory,
    control.aws_opensearch_domain_inventory,
    control.aws_msk_cluster_inventory,
    control.aws_emr_cluster_inventory,
    control.aws_sagemaker_model_inventory
  ]
}
