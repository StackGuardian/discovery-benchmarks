// AWS Infrastructure Resources Inventory Queries
// Resources: SSM Parameter, Elastic Beanstalk Application, Elastic Beanstalk Environment, FSx File System

query "aws_ssm_parameter_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'ssm' as service,
      'aws_ssm_parameter' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'type', type,
        'tier', tier,
        'data_type', data_type,
        'version', version,
        'key_id', key_id,
        'last_modified_date', last_modified_date,
        'last_modified_user', last_modified_user,
        'selector', selector,
        'source_result', source_result,
        'policies', policies
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', key_id) else null end
      ) as references
    from
      aws_ssm_parameter
    order by
      arn;
  EOQ
}

query "aws_elastic_beanstalk_application_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'elasticbeanstalk' as service,
      'aws_elastic_beanstalk_application' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'date_created', date_created,
        'date_updated', date_updated,
        'versions', versions,
        'configuration_templates', configuration_templates,
        'resource_lifecycle_config', resource_lifecycle_config
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_elastic_beanstalk_application
    order by
      arn;
  EOQ
}

query "aws_elastic_beanstalk_environment_inventory" {
  sql = <<-EOQ
    select
      arn,
      environment_id as resource_id,
      environment_name as name,
      region,
      account_id,
      'aws' as cloud,
      'elasticbeanstalk' as service,
      'aws_elastic_beanstalk_environment' as resource_type,
      tags,
      jsonb_build_object(
        'environment_id', environment_id,
        'environment_name', environment_name,
        'application_name', application_name,
        'description', description,
        'status', status,
        'health', health,
        'health_status', health_status,
        'solution_stack_name', solution_stack_name,
        'platform_arn', platform_arn,
        'template_name', template_name,
        'version_label', version_label,
        'cname', cname,
        'endpoint_url', endpoint_url,
        'tier', tier,
        'operations_role', operations_role,
        'configuration_settings', configuration_settings,
        'resources', resources,
        'environment_links', environment_links,
        'managed_actions', managed_actions,
        'abortable_operation_in_progress', abortable_operation_in_progress,
        'date_created', date_created,
        'date_updated', date_updated
      ) as attributes,
      jsonb_build_object(
        'application', jsonb_build_object('type', 'aws_elastic_beanstalk_application', 'name', application_name),
        'operations_role', case when operations_role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', operations_role) else null end
      ) as references
    from
      aws_elastic_beanstalk_environment
    order by
      arn;
  EOQ
}

query "aws_fsx_file_system_inventory" {
  sql = <<-EOQ
    select
      arn,
      file_system_id as resource_id,
      title as name,
      region,
      account_id,
      'aws' as cloud,
      'fsx' as service,
      'aws_fsx_lustre_file_system' as resource_type,
      tags,
      jsonb_build_object(
        'file_system_id', file_system_id,
        'file_system_type', file_system_type,
        'file_system_type_version', file_system_type_version,
        'lifecycle', lifecycle,
        'storage_capacity', storage_capacity,
        'storage_type', storage_type,
        'vpc_id', vpc_id,
        'subnet_ids', subnet_ids,
        'network_interface_ids', network_interface_ids,
        'dns_name', dns_name,
        'kms_key_id', kms_key_id,
        'owner_id', owner_id,
        'creation_time', creation_time,
        'lustre_configuration', lustre_configuration,
        'windows_configuration', windows_configuration,
        'ontap_configuration', ontap_configuration,
        'open_zfs_configuration', open_zfs_configuration,
        'administrative_actions', administrative_actions,
        'failure_details', failure_details
      ) as attributes,
      jsonb_build_object(
        'vpc', case when vpc_id is not null then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id) else null end,
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_fsx_file_system
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_ssm_parameter_inventory" {
  title = "AWS SSM Parameter Inventory"
  query = query.aws_ssm_parameter_inventory
}

control "aws_elastic_beanstalk_application_inventory" {
  title = "AWS Elastic Beanstalk Application Inventory"
  query = query.aws_elastic_beanstalk_application_inventory
}

control "aws_elastic_beanstalk_environment_inventory" {
  title = "AWS Elastic Beanstalk Environment Inventory"
  query = query.aws_elastic_beanstalk_environment_inventory
}

control "aws_fsx_file_system_inventory" {
  title = "AWS FSx File System Inventory"
  query = query.aws_fsx_file_system_inventory
}

// Benchmark grouping all infrastructure inventory queries
benchmark "aws_infrastructure_inventory" {
  title       = "AWS Infrastructure Inventory"
  description = "Complete inventory of AWS infrastructure resources"
  children = [
    control.aws_ssm_parameter_inventory,
    control.aws_elastic_beanstalk_application_inventory,
    control.aws_elastic_beanstalk_environment_inventory,
    control.aws_fsx_file_system_inventory
  ]
}
