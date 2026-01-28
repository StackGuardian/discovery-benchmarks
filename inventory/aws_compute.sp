// AWS Compute Resources Inventory Queries
// Resources: EC2 Instance, Launch Template, Auto Scaling Group, EBS Volume, AMI,
//            Key Pair, Placement Group, EBS Snapshot

query "aws_instance_inventory" {
  sql = <<-EOQ
    select
      arn,
      instance_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_instance' as resource_type,
      tags,
      jsonb_build_object(
        'ami_id', image_id,
        'instance_type', instance_type,
        'key_name', key_name,
        'availability_zone', placement_availability_zone,
        'private_ip_address', private_ip_address,
        'public_ip_address', public_ip_address,
        'private_dns_name', private_dns_name,
        'public_dns_name', public_dns_name,
        'instance_state', instance_state,
        'monitoring_state', monitoring_state,
        'ebs_optimized', ebs_optimized,
        'source_dest_check', source_dest_check,
        'tenancy', placement_tenancy,
        'cpu_core_count', cpu_options_core_count,
        'cpu_threads_per_core', cpu_options_threads_per_core,
        'hibernation_options', hibernation_options,
        'enclave_options', enclave_options,
        'metadata_options', metadata_options,
        'root_device_name', root_device_name,
        'root_device_type', root_device_type,
        'block_device_mappings', block_device_mappings,
        'network_interfaces', network_interfaces,
        'security_groups', security_groups,
        'iam_instance_profile_arn', iam_instance_profile_arn,
        'iam_instance_profile_id', iam_instance_profile_id,
        'launch_time', launch_time,
        'architecture', architecture,
        'platform_details', platform_details,
        'virtualization_type', virtualization_type,
        'hypervisor', hypervisor,
        'state_transition_time', state_transition_time,
        'capacity_reservation_id', capacity_reservation_id,
        'capacity_reservation_specification', capacity_reservation_specification
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id),
        'subnet_id', jsonb_build_object('type', 'aws_subnet', 'id', subnet_id),
        'ami', jsonb_build_object('type', 'aws_ami', 'id', image_id),
        'key_pair', case when key_name is not null then jsonb_build_object('type', 'aws_key_pair', 'name', key_name) else null end,
        'iam_instance_profile', case when iam_instance_profile_arn is not null then jsonb_build_object('type', 'aws_iam_instance_profile', 'arn', iam_instance_profile_arn) else null end
      ) as references
    from
      aws_ec2_instance
    order by
      arn;
  EOQ
}

query "aws_launch_template_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':launch-template/' || launch_template_id as arn,
      launch_template_id as resource_id,
      launch_template_name as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_launch_template' as resource_type,
      tags,
      jsonb_build_object(
        'launch_template_name', launch_template_name,
        'default_version_number', default_version_number,
        'latest_version_number', latest_version_number,
        'created_by', created_by,
        'create_time', create_time,
        'image_id', image_id,
        'instance_type', instance_type,
        'key_name', key_name,
        'ebs_optimized', ebs_optimized,
        'block_device_mappings', block_device_mappings,
        'network_interfaces', network_interfaces,
        'security_group_ids', security_group_ids,
        'security_groups', security_groups,
        'user_data', user_data,
        'iam_instance_profile', iam_instance_profile,
        'monitoring', monitoring,
        'placement', placement,
        'disable_api_termination', disable_api_termination,
        'instance_initiated_shutdown_behavior', instance_initiated_shutdown_behavior,
        'metadata_options', metadata_options,
        'enclave_options', enclave_options,
        'cpu_options', cpu_options,
        'capacity_reservation_specification', capacity_reservation_specification,
        'hibernation_options', hibernation_options,
        'license_specifications', license_specifications
      ) as attributes,
      jsonb_build_object(
        'ami', case when image_id is not null then jsonb_build_object('type', 'aws_ami', 'id', image_id) else null end,
        'key_pair', case when key_name is not null then jsonb_build_object('type', 'aws_key_pair', 'name', key_name) else null end
      ) as references
    from
      aws_ec2_launch_template
    order by
      launch_template_id;
  EOQ
}

query "aws_autoscaling_group_inventory" {
  sql = <<-EOQ
    select
      autoscaling_group_arn as arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'autoscaling' as service,
      'aws_autoscaling_group' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'launch_configuration_name', launch_configuration_name,
        'launch_template_id', launch_template_id,
        'launch_template_name', launch_template_name,
        'launch_template_version', launch_template_version,
        'mixed_instances_policy_launch_template_id', mixed_instances_policy_launch_template_id,
        'mixed_instances_policy_launch_template_name', mixed_instances_policy_launch_template_name,
        'mixed_instances_policy_launch_template_version', mixed_instances_policy_launch_template_version,
        'mixed_instances_policy_launch_template_overrides', mixed_instances_policy_launch_template_overrides,
        'min_size', min_size,
        'max_size', max_size,
        'desired_capacity', desired_capacity,
        'default_cooldown', default_cooldown,
        'availability_zones', availability_zones,
        'load_balancer_names', load_balancer_names,
        'target_group_arns', target_group_arns,
        'health_check_type', health_check_type,
        'health_check_grace_period', health_check_grace_period,
        'instances', instances,
        'suspended_processes', suspended_processes,
        'placement_group', placement_group,
        'vpc_zone_identifier', vpc_zone_identifier,
        'enabled_metrics', enabled_metrics,
        'status', status,
        'termination_policies', termination_policies,
        'new_instances_protected_from_scale_in', new_instances_protected_from_scale_in,
        'service_linked_role_arn', service_linked_role_arn,
        'max_instance_lifetime', max_instance_lifetime,
        'capacity_rebalance', capacity_rebalance,
        'warm_pool_configuration', warm_pool_configuration,
        'warm_pool_size', warm_pool_size,
        'created_time', created_time
      ) as attributes,
      jsonb_build_object(
        'launch_template', case when launch_template_id is not null then jsonb_build_object('type', 'aws_launch_template', 'id', launch_template_id) else null end,
        'service_linked_role', case when service_linked_role_arn is not null then jsonb_build_object('type', 'aws_iam_service_linked_role', 'arn', service_linked_role_arn) else null end
      ) as references
    from
      aws_ec2_autoscaling_group
    order by
      autoscaling_group_arn;
  EOQ
}

query "aws_ebs_volume_inventory" {
  sql = <<-EOQ
    select
      arn,
      volume_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_ebs_volume' as resource_type,
      tags,
      jsonb_build_object(
        'availability_zone', availability_zone,
        'size', size,
        'volume_type', volume_type,
        'iops', iops,
        'throughput', throughput,
        'encrypted', encrypted,
        'kms_key_id', kms_key_id,
        'state', state,
        'snapshot_id', snapshot_id,
        'attachments', attachments,
        'multi_attach_enabled', multi_attach_enabled,
        'fast_restored', fast_restored,
        'outpost_arn', outpost_arn,
        'create_time', create_time
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end,
        'snapshot', case when snapshot_id is not null then jsonb_build_object('type', 'aws_ebs_snapshot', 'id', snapshot_id) else null end
      ) as references
    from
      aws_ebs_volume
    order by
      arn;
  EOQ
}

query "aws_ami_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || '::image/' || image_id as arn,
      image_id as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_ami' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'image_location', image_location,
        'image_type', image_type,
        'architecture', architecture,
        'platform', platform,
        'platform_details', platform_details,
        'virtualization_type', virtualization_type,
        'hypervisor', hypervisor,
        'root_device_type', root_device_type,
        'root_device_name', root_device_name,
        'ena_support', ena_support,
        'sriov_net_support', sriov_net_support,
        'state', state,
        'state_reason', state_reason,
        'public', public,
        'owner_id', owner_id,
        'kernel_id', kernel_id,
        'ramdisk_id', ramdisk_id,
        'block_device_mappings', block_device_mappings,
        'creation_date', creation_date,
        'deprecation_time', deprecation_time,
        'imds_support', imds_support,
        'boot_mode', boot_mode,
        'tpm_support', tpm_support,
        'usage_operation', usage_operation
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_ec2_ami
    where
      owner_id = account_id  -- Only include owned AMIs
    order by
      image_id;
  EOQ
}

query "aws_key_pair_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':key-pair/' || key_pair_id as arn,
      key_pair_id as resource_id,
      key_name as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_key_pair' as resource_type,
      tags,
      jsonb_build_object(
        'key_name', key_name,
        'key_fingerprint', key_fingerprint,
        'key_type', key_type,
        'create_time', create_time,
        'public_key', public_key
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_ec2_key_pair
    order by
      key_pair_id;
  EOQ
}

query "aws_placement_group_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':placement-group/' || group_name as arn,
      group_id as resource_id,
      group_name as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_placement_group' as resource_type,
      tags,
      jsonb_build_object(
        'group_name', group_name,
        'strategy', strategy,
        'state', state,
        'partition_count', partition_count,
        'spread_level', spread_level,
        'group_arn', group_arn
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_ec2_placement_group
    order by
      group_id;
  EOQ
}

query "aws_ebs_snapshot_inventory" {
  sql = <<-EOQ
    select
      arn,
      snapshot_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_ebs_snapshot' as resource_type,
      tags,
      jsonb_build_object(
        'volume_id', volume_id,
        'volume_size', volume_size,
        'description', description,
        'encrypted', encrypted,
        'kms_key_id', kms_key_id,
        'state', state,
        'state_message', state_message,
        'progress', progress,
        'owner_id', owner_id,
        'owner_alias', owner_alias,
        'start_time', start_time,
        'data_encryption_key_id', data_encryption_key_id,
        'outpost_arn', outpost_arn,
        'storage_tier', storage_tier,
        'restore_expiry_time', restore_expiry_time
      ) as attributes,
      jsonb_build_object(
        'volume', case when volume_id is not null then jsonb_build_object('type', 'aws_ebs_volume', 'id', volume_id) else null end,
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end
      ) as references
    from
      aws_ebs_snapshot
    where
      owner_id = account_id  -- Only include owned snapshots
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_instance_inventory" {
  title = "AWS EC2 Instance Inventory"
  query = query.aws_instance_inventory
}

control "aws_launch_template_inventory" {
  title = "AWS Launch Template Inventory"
  query = query.aws_launch_template_inventory
}

control "aws_autoscaling_group_inventory" {
  title = "AWS Auto Scaling Group Inventory"
  query = query.aws_autoscaling_group_inventory
}

control "aws_ebs_volume_inventory" {
  title = "AWS EBS Volume Inventory"
  query = query.aws_ebs_volume_inventory
}

control "aws_ami_inventory" {
  title = "AWS AMI Inventory"
  query = query.aws_ami_inventory
}

control "aws_key_pair_inventory" {
  title = "AWS Key Pair Inventory"
  query = query.aws_key_pair_inventory
}

control "aws_placement_group_inventory" {
  title = "AWS Placement Group Inventory"
  query = query.aws_placement_group_inventory
}

control "aws_ebs_snapshot_inventory" {
  title = "AWS EBS Snapshot Inventory"
  query = query.aws_ebs_snapshot_inventory
}

// Benchmark grouping all compute inventory queries
benchmark "aws_compute_inventory" {
  title       = "AWS Compute Inventory"
  description = "Complete inventory of AWS compute resources"
  children = [
    control.aws_instance_inventory,
    control.aws_launch_template_inventory,
    control.aws_autoscaling_group_inventory,
    control.aws_ebs_volume_inventory,
    control.aws_ami_inventory,
    control.aws_key_pair_inventory,
    control.aws_placement_group_inventory,
    control.aws_ebs_snapshot_inventory
  ]
}
