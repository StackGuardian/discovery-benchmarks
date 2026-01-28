// AWS Messaging & App Services Resources Inventory Queries
// Resources: MQ Broker, SES Domain Identity, AppSync GraphQL API, App Runner Service, Transfer Server

query "aws_mq_broker_inventory" {
  sql = <<-EOQ
    select
      arn,
      broker_id as resource_id,
      broker_name as name,
      region,
      account_id,
      'aws' as cloud,
      'mq' as service,
      'aws_mq_broker' as resource_type,
      tags,
      jsonb_build_object(
        'broker_id', broker_id,
        'broker_name', broker_name,
        'broker_state', broker_state,
        'engine_type', engine_type,
        'engine_version', engine_version,
        'host_instance_type', host_instance_type,
        'deployment_mode', deployment_mode,
        'storage_type', storage_type,
        'authentication_strategy', authentication_strategy,
        'auto_minor_version_upgrade', auto_minor_version_upgrade,
        'publicly_accessible', publicly_accessible,
        'broker_instances', broker_instances,
        'configurations', configurations,
        'encryption_options', encryption_options,
        'logs', logs,
        'maintenance_window_start_time', maintenance_window_start_time,
        'security_groups', security_groups,
        'subnet_ids', subnet_ids,
        'users', users,
        'ldap_server_metadata', ldap_server_metadata,
        'data_replication_mode', data_replication_mode,
        'data_replication_metadata', data_replication_metadata,
        'pending_engine_version', pending_engine_version,
        'pending_host_instance_type', pending_host_instance_type,
        'pending_security_groups', pending_security_groups,
        'actions_required', actions_required,
        'created', created
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_mq_broker
    order by
      arn;
  EOQ
}

query "aws_ses_domain_identity_inventory" {
  sql = <<-EOQ
    select
      arn,
      identity as resource_id,
      identity as name,
      region,
      account_id,
      'aws' as cloud,
      'ses' as service,
      'aws_ses_domain_identity' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'identity', identity,
        'verification_status', verification_status,
        'verification_token', verification_token,
        'dkim_attributes', dkim_attributes,
        'notification_attributes', notification_attributes,
        'identity_mail_from_domain_attributes', identity_mail_from_domain_attributes
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_ses_domain_identity
    order by
      arn;
  EOQ
}

query "aws_appsync_graphql_api_inventory" {
  sql = <<-EOQ
    select
      arn,
      api_id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'appsync' as service,
      'aws_appsync_graphql_api' as resource_type,
      tags,
      jsonb_build_object(
        'api_id', api_id,
        'name', name,
        'api_type', api_type,
        'authentication_type', authentication_type,
        'visibility', visibility,
        'uris', uris,
        'dns', dns,
        'owner', owner,
        'owner_contact', owner_contact,
        'xray_enabled', xray_enabled,
        'waf_web_acl_arn', waf_web_acl_arn,
        'log_config', log_config,
        'user_pool_config', user_pool_config,
        'open_id_connect_config', open_id_connect_config,
        'lambda_authorizer_config', lambda_authorizer_config,
        'additional_authentication_providers', additional_authentication_providers,
        'merged_api_execution_role_arn', merged_api_execution_role_arn,
        'introspection_config', introspection_config,
        'query_depth_limit', query_depth_limit,
        'resolver_count_limit', resolver_count_limit,
        'enhanced_metrics_config', enhanced_metrics_config,
        'api_cache', api_cache
      ) as attributes,
      jsonb_build_object(
        'waf_web_acl', case when waf_web_acl_arn is not null then jsonb_build_object('type', 'aws_wafv2_web_acl', 'arn', waf_web_acl_arn) else null end,
        'merged_api_execution_role', case when merged_api_execution_role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', merged_api_execution_role_arn) else null end
      ) as references
    from
      aws_appsync_graphql_api
    order by
      arn;
  EOQ
}

query "aws_app_runner_service_inventory" {
  sql = <<-EOQ
    select
      arn,
      service_id as resource_id,
      service_name as name,
      region,
      account_id,
      'aws' as cloud,
      'apprunner' as service,
      'aws_apprunner_service' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'service_id', service_id,
        'service_name', service_name,
        'service_url', service_url,
        'source_configuration', source_configuration,
        'instance_configuration', instance_configuration,
        'auto_scaling_configuration_summary', auto_scaling_configuration_summary,
        'network_configuration', network_configuration,
        'observability_configuration', observability_configuration,
        'health_check_configuration', health_check_configuration,
        'kms_key', kms_key,
        'policy_type', policy_type,
        'created_at', created_at,
        'updated_at', updated_at,
        'deleted_at', deleted_at
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key is not null then jsonb_build_object('type', 'aws_kms_key', 'arn', kms_key) else null end
      ) as references
    from
      aws_app_runner_service
    order by
      arn;
  EOQ
}

query "aws_transfer_server_inventory" {
  sql = <<-EOQ
    select
      arn,
      server_id as resource_id,
      server_id as name,
      region,
      account_id,
      'aws' as cloud,
      'transfer' as service,
      'aws_transfer_server' as resource_type,
      tags,
      jsonb_build_object(
        'server_id', server_id,
        'state', state,
        'domain', domain,
        'endpoint_type', endpoint_type,
        'endpoint_details', endpoint_details,
        'identity_provider_type', identity_provider_type,
        'identity_provider_details', identity_provider_details,
        'protocols', protocols,
        'protocol_details', protocol_details,
        'security_policy_name', security_policy_name,
        'logging_role', logging_role,
        'certificate', certificate,
        'host_key_fingerprint', host_key_fingerprint,
        'user_count', user_count,
        'workflow_details', workflow_details,
        'structured_log_destinations', structured_log_destinations,
        'pre_authentication_login_banner', pre_authentication_login_banner,
        'post_authentication_login_banner', post_authentication_login_banner
      ) as attributes,
      jsonb_build_object(
        'logging_role', case when logging_role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', logging_role) else null end,
        'certificate', case when certificate is not null then jsonb_build_object('type', 'aws_acm_certificate', 'arn', certificate) else null end
      ) as references
    from
      aws_transfer_server
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_mq_broker_inventory" {
  title = "AWS MQ Broker Inventory"
  query = query.aws_mq_broker_inventory
}

control "aws_ses_domain_identity_inventory" {
  title = "AWS SES Domain Identity Inventory"
  query = query.aws_ses_domain_identity_inventory
}

control "aws_appsync_graphql_api_inventory" {
  title = "AWS AppSync GraphQL API Inventory"
  query = query.aws_appsync_graphql_api_inventory
}

control "aws_app_runner_service_inventory" {
  title = "AWS App Runner Service Inventory"
  query = query.aws_app_runner_service_inventory
}

control "aws_transfer_server_inventory" {
  title = "AWS Transfer Server Inventory"
  query = query.aws_transfer_server_inventory
}

// Benchmark grouping all messaging inventory queries
benchmark "aws_messaging_inventory" {
  title       = "AWS Messaging & App Services Inventory"
  description = "Complete inventory of AWS messaging and app services resources"
  children = [
    control.aws_mq_broker_inventory,
    control.aws_ses_domain_identity_inventory,
    control.aws_appsync_graphql_api_inventory,
    control.aws_app_runner_service_inventory,
    control.aws_transfer_server_inventory
  ]
}
