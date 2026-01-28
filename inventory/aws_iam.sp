// AWS IAM Resources Inventory Queries
// Resources: IAM Role, IAM Policy, IAM Instance Profile, IAM User, IAM Group

query "aws_iam_role_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      'global' as region,
      account_id,
      'aws' as cloud,
      'iam' as service,
      'aws_iam_role' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'path', path,
        'role_id', role_id,
        'create_date', create_date,
        'description', description,
        'assume_role_policy_document', assume_role_policy_document,
        'assume_role_policy_document_std', assume_role_policy_document_std,
        'max_session_duration', max_session_duration,
        'permissions_boundary_arn', permissions_boundary_arn,
        'permissions_boundary_type', permissions_boundary_type,
        'role_last_used_date', role_last_used_date,
        'role_last_used_region', role_last_used_region,
        'inline_policies', inline_policies,
        'inline_policies_std', inline_policies_std,
        'attached_policy_arns', attached_policy_arns,
        'instance_profile_arns', instance_profile_arns
      ) as attributes,
      jsonb_build_object(
        'permissions_boundary', case when permissions_boundary_arn is not null then jsonb_build_object('type', 'aws_iam_policy', 'arn', permissions_boundary_arn) else null end
      ) as references
    from
      aws_iam_role
    order by
      arn;
  EOQ
}

query "aws_iam_policy_inventory" {
  sql = <<-EOQ
    select
      arn,
      policy_id as resource_id,
      name as name,
      'global' as region,
      account_id,
      'aws' as cloud,
      'iam' as service,
      'aws_iam_policy' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'policy_id', policy_id,
        'path', path,
        'is_attachable', is_attachable,
        'is_aws_managed', is_aws_managed,
        'create_date', create_date,
        'update_date', update_date,
        'description', description,
        'default_version_id', default_version_id,
        'attachment_count', attachment_count,
        'permissions_boundary_usage_count', permissions_boundary_usage_count,
        'policy', policy,
        'policy_std', policy_std
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_iam_policy
    where
      not is_aws_managed  -- Only include customer managed policies
    order by
      arn;
  EOQ
}

query "aws_iam_instance_profile_inventory" {
  sql = <<-EOQ
    select
      arn,
      instance_profile_id as resource_id,
      name as name,
      'global' as region,
      account_id,
      'aws' as cloud,
      'iam' as service,
      'aws_iam_instance_profile' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'instance_profile_id', instance_profile_id,
        'path', path,
        'create_date', create_date,
        'roles', roles
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_iam_instance_profile
    order by
      arn;
  EOQ
}

query "aws_iam_user_inventory" {
  sql = <<-EOQ
    select
      arn,
      user_id as resource_id,
      name as name,
      'global' as region,
      account_id,
      'aws' as cloud,
      'iam' as service,
      'aws_iam_user' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'user_id', user_id,
        'path', path,
        'create_date', create_date,
        'password_last_used', password_last_used,
        'permissions_boundary_arn', permissions_boundary_arn,
        'permissions_boundary_type', permissions_boundary_type,
        'mfa_enabled', mfa_enabled,
        'mfa_devices', mfa_devices,
        'groups', groups,
        'inline_policies', inline_policies,
        'inline_policies_std', inline_policies_std,
        'attached_policy_arns', attached_policy_arns,
        'login_profile', login_profile
      ) as attributes,
      jsonb_build_object(
        'permissions_boundary', case when permissions_boundary_arn is not null then jsonb_build_object('type', 'aws_iam_policy', 'arn', permissions_boundary_arn) else null end
      ) as references
    from
      aws_iam_user
    order by
      arn;
  EOQ
}

query "aws_iam_group_inventory" {
  sql = <<-EOQ
    select
      arn,
      group_id as resource_id,
      name as name,
      'global' as region,
      account_id,
      'aws' as cloud,
      'iam' as service,
      'aws_iam_group' as resource_type,
      '{}'::jsonb as tags,
      jsonb_build_object(
        'name', name,
        'group_id', group_id,
        'path', path,
        'create_date', create_date,
        'users', users,
        'inline_policies', inline_policies,
        'inline_policies_std', inline_policies_std,
        'attached_policy_arns', attached_policy_arns
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_iam_group
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_iam_role_inventory" {
  title = "AWS IAM Role Inventory"
  query = query.aws_iam_role_inventory
}

control "aws_iam_policy_inventory" {
  title = "AWS IAM Policy Inventory"
  query = query.aws_iam_policy_inventory
}

control "aws_iam_instance_profile_inventory" {
  title = "AWS IAM Instance Profile Inventory"
  query = query.aws_iam_instance_profile_inventory
}

control "aws_iam_user_inventory" {
  title = "AWS IAM User Inventory"
  query = query.aws_iam_user_inventory
}

control "aws_iam_group_inventory" {
  title = "AWS IAM Group Inventory"
  query = query.aws_iam_group_inventory
}

// Benchmark grouping all IAM inventory queries
benchmark "aws_iam_inventory" {
  title       = "AWS IAM Inventory"
  description = "Complete inventory of AWS IAM resources"
  children = [
    control.aws_iam_role_inventory,
    control.aws_iam_policy_inventory,
    control.aws_iam_instance_profile_inventory,
    control.aws_iam_user_inventory,
    control.aws_iam_group_inventory
  ]
}
