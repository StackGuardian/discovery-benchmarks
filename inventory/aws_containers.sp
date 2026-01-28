// AWS Container Resources Inventory Queries
// Resources: ECS Cluster, ECS Service, ECS Task Definition, ECR Repository, EKS Cluster

query "aws_ecs_cluster_inventory" {
  sql = <<-EOQ
    select
      cluster_arn as arn,
      cluster_name as resource_id,
      cluster_name as name,
      region,
      account_id,
      'aws' as cloud,
      'ecs' as service,
      'aws_ecs_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'cluster_name', cluster_name,
        'status', status,
        'registered_container_instances_count', registered_container_instances_count,
        'running_tasks_count', running_tasks_count,
        'pending_tasks_count', pending_tasks_count,
        'active_services_count', active_services_count,
        'capacity_providers', capacity_providers,
        'default_capacity_provider_strategy', default_capacity_provider_strategy,
        'settings', settings,
        'configuration', configuration,
        'service_connect_defaults', service_connect_defaults,
        'statistics', statistics,
        'attachments', attachments,
        'attachments_status', attachments_status
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_ecs_cluster
    order by
      cluster_arn;
  EOQ
}

query "aws_ecs_service_inventory" {
  sql = <<-EOQ
    select
      arn,
      service_name as resource_id,
      service_name as name,
      region,
      account_id,
      'aws' as cloud,
      'ecs' as service,
      'aws_ecs_service' as resource_type,
      tags,
      jsonb_build_object(
        'service_name', service_name,
        'cluster_arn', cluster_arn,
        'task_definition', task_definition,
        'desired_count', desired_count,
        'running_count', running_count,
        'pending_count', pending_count,
        'launch_type', launch_type,
        'capacity_provider_strategy', capacity_provider_strategy,
        'platform_version', platform_version,
        'platform_family', platform_family,
        'status', status,
        'role_arn', role_arn,
        'created_at', created_at,
        'created_by', created_by,
        'deployment_configuration', deployment_configuration,
        'deployments', deployments,
        'deployment_controller', deployment_controller,
        'enable_ecs_managed_tags', enable_ecs_managed_tags,
        'enable_execute_command', enable_execute_command,
        'events', events,
        'health_check_grace_period_seconds', health_check_grace_period_seconds,
        'load_balancers', load_balancers,
        'network_configuration', network_configuration,
        'placement_constraints', placement_constraints,
        'placement_strategy', placement_strategy,
        'propagate_tags', propagate_tags,
        'scheduling_strategy', scheduling_strategy,
        'service_registries', service_registries,
        'task_sets', task_sets
      ) as attributes,
      jsonb_build_object(
        'cluster', jsonb_build_object('type', 'aws_ecs_cluster', 'arn', cluster_arn),
        'task_definition', jsonb_build_object('type', 'aws_ecs_task_definition', 'arn', task_definition),
        'role', case when role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', role_arn) else null end
      ) as references
    from
      aws_ecs_service
    order by
      arn;
  EOQ
}

query "aws_ecs_task_definition_inventory" {
  sql = <<-EOQ
    select
      task_definition_arn as arn,
      task_definition_arn as resource_id,
      family as name,
      region,
      account_id,
      'aws' as cloud,
      'ecs' as service,
      'aws_ecs_task_definition' as resource_type,
      tags,
      jsonb_build_object(
        'family', family,
        'revision', revision,
        'status', status,
        'task_role_arn', task_role_arn,
        'execution_role_arn', execution_role_arn,
        'network_mode', network_mode,
        'container_definitions', container_definitions,
        'volumes', volumes,
        'placement_constraints', placement_constraints,
        'requires_compatibilities', requires_compatibilities,
        'cpu', cpu,
        'memory', memory,
        'pid_mode', pid_mode,
        'ipc_mode', ipc_mode,
        'proxy_configuration', proxy_configuration,
        'inference_accelerators', inference_accelerators,
        'ephemeral_storage', ephemeral_storage,
        'runtime_platform', runtime_platform,
        'registered_at', registered_at,
        'registered_by', registered_by,
        'deregistered_at', deregistered_at
      ) as attributes,
      jsonb_build_object(
        'task_role', case when task_role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', task_role_arn) else null end,
        'execution_role', case when execution_role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', execution_role_arn) else null end
      ) as references
    from
      aws_ecs_task_definition
    where
      status = 'ACTIVE'
    order by
      task_definition_arn;
  EOQ
}

query "aws_ecr_repository_inventory" {
  sql = <<-EOQ
    select
      arn,
      repository_name as resource_id,
      repository_name as name,
      region,
      account_id,
      'aws' as cloud,
      'ecr' as service,
      'aws_ecr_repository' as resource_type,
      tags,
      jsonb_build_object(
        'repository_name', repository_name,
        'registry_id', registry_id,
        'repository_uri', repository_uri,
        'created_at', created_at,
        'image_tag_mutability', image_tag_mutability,
        'image_scanning_configuration', image_scanning_configuration,
        'encryption_configuration', encryption_configuration,
        'lifecycle_policy', lifecycle_policy,
        'policy', policy,
        'policy_std', policy_std
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when encryption_configuration ->> 'kmsKey' is not null then jsonb_build_object('type', 'aws_kms_key', 'arn', encryption_configuration ->> 'kmsKey') else null end
      ) as references
    from
      aws_ecr_repository
    order by
      arn;
  EOQ
}

query "aws_eks_cluster_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'eks' as service,
      'aws_eks_cluster' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'version', version,
        'status', status,
        'created_at', created_at,
        'endpoint', endpoint,
        'role_arn', role_arn,
        'platform_version', platform_version,
        'resources_vpc_config', resources_vpc_config,
        'kubernetes_network_config', kubernetes_network_config,
        'logging', logging,
        'identity', identity,
        'certificate_authority', certificate_authority,
        'client_request_token', client_request_token,
        'encryption_config', encryption_config,
        'connector_config', connector_config,
        'id', id,
        'health', health,
        'outpost_config', outpost_config,
        'access_config', access_config
      ) as attributes,
      jsonb_build_object(
        'role', jsonb_build_object('type', 'aws_iam_role', 'arn', role_arn),
        'vpc', case when resources_vpc_config ->> 'vpcId' is not null then jsonb_build_object('type', 'aws_vpc', 'id', resources_vpc_config ->> 'vpcId') else null end
      ) as references
    from
      aws_eks_cluster
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_ecs_cluster_inventory" {
  title = "AWS ECS Cluster Inventory"
  query = query.aws_ecs_cluster_inventory
}

control "aws_ecs_service_inventory" {
  title = "AWS ECS Service Inventory"
  query = query.aws_ecs_service_inventory
}

control "aws_ecs_task_definition_inventory" {
  title = "AWS ECS Task Definition Inventory"
  query = query.aws_ecs_task_definition_inventory
}

control "aws_ecr_repository_inventory" {
  title = "AWS ECR Repository Inventory"
  query = query.aws_ecr_repository_inventory
}

control "aws_eks_cluster_inventory" {
  title = "AWS EKS Cluster Inventory"
  query = query.aws_eks_cluster_inventory
}

// Benchmark grouping all container inventory queries
benchmark "aws_containers_inventory" {
  title       = "AWS Containers Inventory"
  description = "Complete inventory of AWS container resources"
  children = [
    control.aws_ecs_cluster_inventory,
    control.aws_ecs_service_inventory,
    control.aws_ecs_task_definition_inventory,
    control.aws_ecr_repository_inventory,
    control.aws_eks_cluster_inventory
  ]
}
