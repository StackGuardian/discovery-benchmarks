// AWS Security Resources Inventory Queries
// Resources: WAFv2 Web ACL, WAFv2 IP Set, WAFv2 Rule Group, GuardDuty Detector, SecurityHub, Config Rule

query "aws_wafv2_web_acl_inventory" {
  sql = <<-EOQ
    select
      arn,
      id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'wafv2' as service,
      'aws_wafv2_web_acl' as resource_type,
      tags,
      jsonb_build_object(
        'id', id,
        'name', name,
        'description', description,
        'scope', scope,
        'capacity', capacity,
        'default_action', default_action,
        'rules', rules,
        'visibility_config', visibility_config,
        'custom_response_bodies', custom_response_bodies,
        'label_namespace', label_namespace,
        'managed_by_firewall_manager', managed_by_firewall_manager,
        'associated_resources', associated_resources,
        'logging_configuration', logging_configuration,
        'token_domains', token_domains,
        'pre_process_firewall_manager_rule_groups', pre_process_firewall_manager_rule_groups,
        'post_process_firewall_manager_rule_groups', post_process_firewall_manager_rule_groups
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_wafv2_web_acl
    order by
      arn;
  EOQ
}

query "aws_wafv2_ip_set_inventory" {
  sql = <<-EOQ
    select
      arn,
      id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'wafv2' as service,
      'aws_wafv2_ip_set' as resource_type,
      tags,
      jsonb_build_object(
        'id', id,
        'name', name,
        'description', description,
        'scope', scope,
        'ip_address_version', ip_address_version,
        'addresses', addresses
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_wafv2_ip_set
    order by
      arn;
  EOQ
}

query "aws_wafv2_rule_group_inventory" {
  sql = <<-EOQ
    select
      arn,
      id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'wafv2' as service,
      'aws_wafv2_rule_group' as resource_type,
      tags,
      jsonb_build_object(
        'id', id,
        'name', name,
        'description', description,
        'scope', scope,
        'capacity', capacity,
        'rules', rules,
        'visibility_config', visibility_config
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_wafv2_rule_group
    order by
      arn;
  EOQ
}

query "aws_guardduty_detector_inventory" {
  sql = <<-EOQ
    select
      arn,
      detector_id as resource_id,
      detector_id as name,
      region,
      account_id,
      'aws' as cloud,
      'guardduty' as service,
      'aws_guardduty_detector' as resource_type,
      tags,
      jsonb_build_object(
        'detector_id', detector_id,
        'status', status,
        'service_role', service_role,
        'finding_publishing_frequency', finding_publishing_frequency,
        'data_sources', data_sources,
        'features', features,
        'master_account', master_account,
        'created_at', created_at,
        'updated_at', updated_at
      ) as attributes,
      jsonb_build_object(
        'service_role', case when service_role is not null then jsonb_build_object('type', 'aws_iam_role', 'arn', service_role) else null end
      ) as references
    from
      aws_guardduty_detector
    order by
      arn;
  EOQ
}

query "aws_securityhub_hub_inventory" {
  sql = <<-EOQ
    select
      hub_arn as arn,
      hub_arn as resource_id,
      'securityhub-' || region as name,
      region,
      account_id,
      'aws' as cloud,
      'securityhub' as service,
      'aws_securityhub_account' as resource_type,
      tags,
      jsonb_build_object(
        'hub_arn', hub_arn,
        'auto_enable_controls', auto_enable_controls,
        'administrator_account', administrator_account,
        'subscribed_at', subscribed_at
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_securityhub_hub
    order by
      hub_arn;
  EOQ
}

query "aws_config_rule_inventory" {
  sql = <<-EOQ
    select
      arn,
      rule_id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'config' as service,
      'aws_config_config_rule' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'rule_id', rule_id,
        'description', description,
        'rule_state', rule_state,
        'source', source,
        'scope', scope,
        'input_parameters', input_parameters,
        'maximum_execution_frequency', maximum_execution_frequency,
        'evaluation_modes', evaluation_modes,
        'created_by', created_by,
        'compliance_by_config_rule', compliance_by_config_rule
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_config_rule
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_wafv2_web_acl_inventory" {
  title = "AWS WAFv2 Web ACL Inventory"
  query = query.aws_wafv2_web_acl_inventory
}

control "aws_wafv2_ip_set_inventory" {
  title = "AWS WAFv2 IP Set Inventory"
  query = query.aws_wafv2_ip_set_inventory
}

control "aws_wafv2_rule_group_inventory" {
  title = "AWS WAFv2 Rule Group Inventory"
  query = query.aws_wafv2_rule_group_inventory
}

control "aws_guardduty_detector_inventory" {
  title = "AWS GuardDuty Detector Inventory"
  query = query.aws_guardduty_detector_inventory
}

control "aws_securityhub_hub_inventory" {
  title = "AWS Security Hub Inventory"
  query = query.aws_securityhub_hub_inventory
}

control "aws_config_rule_inventory" {
  title = "AWS Config Rule Inventory"
  query = query.aws_config_rule_inventory
}

// Benchmark grouping all security inventory queries
benchmark "aws_security_inventory" {
  title       = "AWS Security Inventory"
  description = "Complete inventory of AWS security resources"
  children = [
    control.aws_wafv2_web_acl_inventory,
    control.aws_wafv2_ip_set_inventory,
    control.aws_wafv2_rule_group_inventory,
    control.aws_guardduty_detector_inventory,
    control.aws_securityhub_hub_inventory,
    control.aws_config_rule_inventory
  ]
}
