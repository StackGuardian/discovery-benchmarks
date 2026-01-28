// AWS Serverless Resources Inventory Queries
// Resources: Lambda Function, Lambda Layer, API Gateway REST API, API Gateway v2,
//            Step Functions, SNS Subscription, Cognito User Pool, Cognito Identity Pool

query "aws_lambda_function_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'lambda' as service,
      'aws_lambda_function' as resource_type,
      tags,
      jsonb_build_object(
        'function_name', name,
        'description', description,
        'handler', handler,
        'runtime', runtime,
        'code_sha_256', code_sha_256,
        'code_size', code_size,
        'timeout', timeout,
        'memory_size', memory_size,
        'role', role,
        'kms_key_arn', kms_key_arn,
        'last_modified', last_modified,
        'last_update_status', last_update_status,
        'last_update_status_reason', last_update_status_reason,
        'last_update_status_reason_code', last_update_status_reason_code,
        'state', state,
        'state_reason', state_reason,
        'state_reason_code', state_reason_code,
        'version', version,
        'revision_id', revision_id,
        'package_type', package_type,
        'architectures', architectures,
        'ephemeral_storage', ephemeral_storage,
        'snap_start', snap_start,
        'runtime_version_config', runtime_version_config,
        'logging_config', logging_config,
        'dead_letter_config', dead_letter_config,
        'environment_variables', environment_variables,
        'file_system_configs', file_system_configs,
        'layers', layers,
        'tracing_config', tracing_config,
        'vpc_id', vpc_id,
        'vpc_security_group_ids', vpc_security_group_ids,
        'vpc_subnet_ids', vpc_subnet_ids,
        'reserved_concurrent_executions', reserved_concurrent_executions,
        'policy', policy,
        'policy_std', policy_std,
        'url_config', url_config
      ) as attributes,
      jsonb_build_object(
        'role', jsonb_build_object('type', 'aws_iam_role', 'arn', role),
        'vpc_id', case when vpc_id is not null then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id) else null end,
        'kms_key', case when kms_key_arn is not null then jsonb_build_object('type', 'aws_kms_key', 'arn', kms_key_arn) else null end
      ) as references
    from
      aws_lambda_function
    order by
      arn;
  EOQ
}

query "aws_lambda_layer_version_inventory" {
  sql = <<-EOQ
    select
      arn,
      layer_name || ':' || version::text as resource_id,
      layer_name as name,
      region,
      account_id,
      'aws' as cloud,
      'lambda' as service,
      'aws_lambda_layer_version' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'layer_name', layer_name,
        'layer_arn', layer_arn,
        'version', version,
        'description', description,
        'created_date', created_date,
        'license_info', license_info,
        'compatible_runtimes', compatible_runtimes,
        'compatible_architectures', compatible_architectures,
        'content', content
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_lambda_layer_version
    order by
      arn;
  EOQ
}

query "aws_api_gateway_rest_api_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:apigateway:' || region || '::/restapis/' || id as arn,
      id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'apigateway' as service,
      'aws_api_gateway_rest_api' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'api_id', id,
        'description', description,
        'created_date', created_date,
        'version', version,
        'api_key_source', api_key_source,
        'binary_media_types', binary_media_types,
        'disable_execute_api_endpoint', disable_execute_api_endpoint,
        'endpoint_configuration', endpoint_configuration,
        'minimum_compression_size', minimum_compression_size,
        'policy', policy,
        'policy_std', policy_std,
        'root_resource_id', root_resource_id,
        'warnings', warnings
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_api_gateway_rest_api
    order by
      id;
  EOQ
}

query "aws_apigatewayv2_api_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:apigateway:' || region || '::/apis/' || api_id as arn,
      api_id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'apigateway' as service,
      'aws_apigatewayv2_api' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'api_id', api_id,
        'api_endpoint', api_endpoint,
        'api_gateway_managed', api_gateway_managed,
        'api_key_selection_expression', api_key_selection_expression,
        'cors_configuration', cors_configuration,
        'created_date', created_date,
        'description', description,
        'disable_execute_api_endpoint', disable_execute_api_endpoint,
        'disable_schema_validation', disable_schema_validation,
        'import_info', import_info,
        'protocol_type', protocol_type,
        'route_selection_expression', route_selection_expression,
        'version', version,
        'warnings', warnings
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_api_gatewayv2_api
    order by
      api_id;
  EOQ
}

query "aws_sfn_state_machine_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'stepfunctions' as service,
      'aws_sfn_state_machine' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'status', status,
        'type', type,
        'definition', definition,
        'description', description,
        'role_arn', role_arn,
        'creation_date', creation_date,
        'logging_configuration', logging_configuration,
        'tracing_configuration', tracing_configuration,
        'label', label,
        'revision_id', revision_id
      ) as attributes,
      jsonb_build_object(
        'role', case when role_arn is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', role_arn) else null end
      ) as references
    from
      aws_sfn_state_machine
    order by
      arn;
  EOQ
}

query "aws_sns_topic_subscription_inventory" {
  sql = <<-EOQ
    select
      subscription_arn as arn,
      subscription_arn as resource_id,
      title as name,
      region,
      account_id,
      'aws' as cloud,
      'sns' as service,
      'aws_sns_topic_subscription' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'subscription_arn', subscription_arn,
        'topic_arn', topic_arn,
        'protocol', protocol,
        'endpoint', endpoint,
        'owner', owner,
        'pending_confirmation', pending_confirmation,
        'confirmation_was_authenticated', confirmation_was_authenticated,
        'delivery_policy', delivery_policy,
        'effective_delivery_policy', effective_delivery_policy,
        'filter_policy', filter_policy,
        'raw_message_delivery', raw_message_delivery,
        'redrive_policy', redrive_policy
      ) as attributes,
      jsonb_build_object(
        'topic', jsonb_build_object('type', 'aws_sns_topic', 'arn', topic_arn)
      ) as references
    from
      aws_sns_topic_subscription
    where
      subscription_arn != 'PendingConfirmation'
    order by
      subscription_arn;
  EOQ
}

query "aws_cognito_user_pool_inventory" {
  sql = <<-EOQ
    select
      arn,
      id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'cognito' as service,
      'aws_cognito_user_pool' as resource_type,
      tags,
      jsonb_build_object(
        'id', id,
        'name', name,
        'status', status,
        'domain', domain,
        'custom_domain', custom_domain,
        'estimated_number_of_users', estimated_number_of_users,
        'mfa_configuration', mfa_configuration,
        'deletion_protection', deletion_protection,
        'username_attributes', username_attributes,
        'alias_attributes', alias_attributes,
        'auto_verified_attributes', auto_verified_attributes,
        'schema_attributes', schema_attributes,
        'policies', policies,
        'lambda_config', lambda_config,
        'admin_create_user_config', admin_create_user_config,
        'device_configuration', device_configuration,
        'email_configuration', email_configuration,
        'sms_configuration', sms_configuration,
        'username_configuration', username_configuration,
        'user_attribute_update_settings', user_attribute_update_settings,
        'user_pool_add_ons', user_pool_add_ons,
        'verification_message_template', verification_message_template,
        'account_recovery_setting', account_recovery_setting,
        'creation_date', creation_date,
        'last_modified_date', last_modified_date
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_cognito_user_pool
    order by
      arn;
  EOQ
}

query "aws_cognito_identity_pool_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:cognito-identity:' || region || ':' || account_id || ':identitypool/' || identity_pool_id as arn,
      identity_pool_id as resource_id,
      identity_pool_name as name,
      region,
      account_id,
      'aws' as cloud,
      'cognito' as service,
      'aws_cognito_identity_pool' as resource_type,
      tags,
      jsonb_build_object(
        'identity_pool_id', identity_pool_id,
        'identity_pool_name', identity_pool_name,
        'allow_unauthenticated_identities', allow_unauthenticated_identities,
        'allow_classic_flow', allow_classic_flow,
        'cognito_identity_providers', cognito_identity_providers,
        'developer_provider_name', developer_provider_name,
        'open_id_connect_provider_arns', open_id_connect_provider_arns,
        'saml_provider_arns', saml_provider_arns,
        'supported_login_providers', supported_login_providers
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_cognito_identity_pool
    order by
      identity_pool_id;
  EOQ
}

// Controls wrapping inventory queries
control "aws_lambda_function_inventory" {
  title = "AWS Lambda Function Inventory"
  query = query.aws_lambda_function_inventory
}

control "aws_lambda_layer_version_inventory" {
  title = "AWS Lambda Layer Version Inventory"
  query = query.aws_lambda_layer_version_inventory
}

control "aws_api_gateway_rest_api_inventory" {
  title = "AWS API Gateway REST API Inventory"
  query = query.aws_api_gateway_rest_api_inventory
}

control "aws_apigatewayv2_api_inventory" {
  title = "AWS API Gateway v2 API Inventory"
  query = query.aws_apigatewayv2_api_inventory
}

control "aws_sfn_state_machine_inventory" {
  title = "AWS Step Functions State Machine Inventory"
  query = query.aws_sfn_state_machine_inventory
}

control "aws_sns_topic_subscription_inventory" {
  title = "AWS SNS Topic Subscription Inventory"
  query = query.aws_sns_topic_subscription_inventory
}

control "aws_cognito_user_pool_inventory" {
  title = "AWS Cognito User Pool Inventory"
  query = query.aws_cognito_user_pool_inventory
}

control "aws_cognito_identity_pool_inventory" {
  title = "AWS Cognito Identity Pool Inventory"
  query = query.aws_cognito_identity_pool_inventory
}

// Benchmark grouping all serverless inventory queries
benchmark "aws_serverless_inventory" {
  title       = "AWS Serverless Inventory"
  description = "Complete inventory of AWS serverless resources"
  children = [
    control.aws_lambda_function_inventory,
    control.aws_lambda_layer_version_inventory,
    control.aws_api_gateway_rest_api_inventory,
    control.aws_apigatewayv2_api_inventory,
    control.aws_sfn_state_machine_inventory,
    control.aws_sns_topic_subscription_inventory,
    control.aws_cognito_user_pool_inventory,
    control.aws_cognito_identity_pool_inventory
  ]
}
