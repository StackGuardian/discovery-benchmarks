// AWS CI/CD & DevOps Resources Inventory Queries
// Resources: CodeBuild Project, CodePipeline, CodeDeploy App, CloudFormation Stack

query "aws_codebuild_project_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'codebuild' as service,
      'aws_codebuild_project' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'source', source,
        'source_version', source_version,
        'secondary_sources', secondary_sources,
        'secondary_source_versions', secondary_source_versions,
        'artifacts', artifacts,
        'secondary_artifacts', secondary_artifacts,
        'cache', cache,
        'environment', environment,
        'service_role', service_role,
        'timeout_in_minutes', timeout_in_minutes,
        'queued_timeout_in_minutes', queued_timeout_in_minutes,
        'encryption_key', encryption_key,
        'badge', badge,
        'logs_config', logs_config,
        'vpc_config', vpc_config,
        'file_system_locations', file_system_locations,
        'build_batch_config', build_batch_config,
        'concurrent_build_limit', concurrent_build_limit,
        'project_visibility', project_visibility,
        'public_project_alias', public_project_alias,
        'resource_access_role', resource_access_role,
        'webhook', webhook,
        'created', created,
        'last_modified', last_modified
      ) as attributes,
      jsonb_build_object(
        'service_role', case when service_role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', service_role) else null end,
        'encryption_key', case when encryption_key is not null then jsonb_build_object('type', 'aws_kms_key', 'arn', encryption_key) else null end
      ) as references
    from
      aws_codebuild_project
    order by
      arn;
  EOQ
}

query "aws_codepipeline_pipeline_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'codepipeline' as service,
      'aws_codepipeline' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'pipeline_type', pipeline_type,
        'execution_mode', execution_mode,
        'role_arn', role_arn,
        'stages', stages,
        'artifact_stores', artifact_stores,
        'encryption_key', encryption_key,
        'variables', variables,
        'triggers', triggers,
        'version', version,
        'created_at', created_at,
        'updated_at', updated_at
      ) as attributes,
      jsonb_build_object(
        'role', case when role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', role_arn) else null end
      ) as references
    from
      aws_codepipeline_pipeline
    order by
      arn;
  EOQ
}

query "aws_codedeploy_app_inventory" {
  sql = <<-EOQ
    select
      arn,
      application_id as resource_id,
      application_name as name,
      region,
      account_id,
      'aws' as cloud,
      'codedeploy' as service,
      'aws_codedeploy_app' as resource_type,
      tags,
      jsonb_build_object(
        'application_id', application_id,
        'application_name', application_name,
        'compute_platform', compute_platform,
        'github_account_name', github_account_name,
        'linked_to_github', linked_to_github,
        'create_time', create_time
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_codedeploy_app
    order by
      arn;
  EOQ
}

query "aws_cloudformation_stack_inventory" {
  sql = <<-EOQ
    select
      id as arn,
      id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'cloudformation' as service,
      'aws_cloudformation_stack' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'status', status,
        'stack_drift_status', stack_drift_status,
        'creation_time', creation_time,
        'last_updated_time', last_updated_time,
        'deletion_time', deletion_time,
        'role_arn', role_arn,
        'disable_rollback', disable_rollback,
        'enable_termination_protection', enable_termination_protection,
        'timeout_in_minutes', timeout_in_minutes,
        'capabilities', capabilities,
        'notification_arns', notification_arns,
        'outputs', outputs,
        'parameters', parameters,
        'resources', resources,
        'rollback_configuration', rollback_configuration,
        'parent_id', parent_id,
        'root_id', root_id,
        'change_set_id', change_set_id,
        'stack_status_reason', stack_status_reason,
        'detailed_status', detailed_status,
        'retain_except_on_create', retain_except_on_create
      ) as attributes,
      jsonb_build_object(
        'role', case when role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', role_arn) else null end
      ) as references
    from
      aws_cloudformation_stack
    order by
      id;
  EOQ
}

// Controls wrapping inventory queries
control "aws_codebuild_project_inventory" {
  title = "AWS CodeBuild Project Inventory"
  query = query.aws_codebuild_project_inventory
}

control "aws_codepipeline_pipeline_inventory" {
  title = "AWS CodePipeline Pipeline Inventory"
  query = query.aws_codepipeline_pipeline_inventory
}

control "aws_codedeploy_app_inventory" {
  title = "AWS CodeDeploy Application Inventory"
  query = query.aws_codedeploy_app_inventory
}

control "aws_cloudformation_stack_inventory" {
  title = "AWS CloudFormation Stack Inventory"
  query = query.aws_cloudformation_stack_inventory
}

// Benchmark grouping all CI/CD inventory queries
benchmark "aws_cicd_inventory" {
  title       = "AWS CI/CD & DevOps Inventory"
  description = "Complete inventory of AWS CI/CD and DevOps resources"
  children = [
    control.aws_codebuild_project_inventory,
    control.aws_codepipeline_pipeline_inventory,
    control.aws_codedeploy_app_inventory,
    control.aws_cloudformation_stack_inventory
  ]
}
