// AWS Load Balancer Resources Inventory Queries
// Resources: ALB/NLB, Target Group, Listener, Listener Rule

query "aws_lb_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'elbv2' as service,
      'aws_lb' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'type', type,
        'scheme', scheme,
        'state_code', state_code,
        'state_reason', state_reason,
        'dns_name', dns_name,
        'canonical_hosted_zone_id', canonical_hosted_zone_id,
        'created_time', created_time,
        'vpc_id', vpc_id,
        'availability_zones', availability_zones,
        'security_groups', security_groups,
        'ip_address_type', ip_address_type,
        'customer_owned_ipv4_pool', customer_owned_ipv4_pool,
        'load_balancer_attributes', load_balancer_attributes,
        'enforce_security_group_inbound_rules_on_private_link_traffic', enforce_security_group_inbound_rules_on_private_link_traffic
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_ec2_load_balancer_listener
    where
      type in ('application', 'network')
    order by
      arn;
  EOQ
}

query "aws_lb_application_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'elbv2' as service,
      'aws_lb' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'type', type,
        'scheme', scheme,
        'state_code', state_code,
        'state_reason', state_reason,
        'dns_name', dns_name,
        'canonical_hosted_zone_id', canonical_hosted_zone_id,
        'created_time', created_time,
        'vpc_id', vpc_id,
        'availability_zones', availability_zones,
        'security_groups', security_groups,
        'ip_address_type', ip_address_type,
        'load_balancer_attributes', load_balancer_attributes
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_ec2_application_load_balancer
    order by
      arn;
  EOQ
}

query "aws_lb_network_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'elbv2' as service,
      'aws_lb' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'type', type,
        'scheme', scheme,
        'state_code', state_code,
        'state_reason', state_reason,
        'dns_name', dns_name,
        'canonical_hosted_zone_id', canonical_hosted_zone_id,
        'created_time', created_time,
        'vpc_id', vpc_id,
        'availability_zones', availability_zones,
        'security_groups', security_groups,
        'ip_address_type', ip_address_type,
        'load_balancer_attributes', load_balancer_attributes
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_ec2_network_load_balancer
    order by
      arn;
  EOQ
}

query "aws_lb_target_group_inventory" {
  sql = <<-EOQ
    select
      target_group_arn as arn,
      target_group_name as resource_id,
      target_group_name as name,
      region,
      account_id,
      'aws' as cloud,
      'elbv2' as service,
      'aws_lb_target_group' as resource_type,
      tags,
      jsonb_build_object(
        'target_group_name', target_group_name,
        'protocol', protocol,
        'port', port,
        'vpc_id', vpc_id,
        'target_type', target_type,
        'health_check_enabled', health_check_enabled,
        'health_check_interval_seconds', health_check_interval_seconds,
        'health_check_path', health_check_path,
        'health_check_port', health_check_port,
        'health_check_protocol', health_check_protocol,
        'health_check_timeout_seconds', health_check_timeout_seconds,
        'healthy_threshold_count', healthy_threshold_count,
        'unhealthy_threshold_count', unhealthy_threshold_count,
        'matcher', matcher,
        'load_balancer_arns', load_balancer_arns,
        'protocol_version', protocol_version,
        'ip_address_type', ip_address_type,
        'target_health_descriptions', target_health_descriptions
      ) as attributes,
      jsonb_build_object(
        'vpc_id', case when vpc_id is not null then jsonb_build_object('type', 'aws_vpc', 'id', vpc_id) else null end
      ) as references
    from
      aws_ec2_target_group
    order by
      target_group_arn;
  EOQ
}

query "aws_lb_listener_inventory" {
  sql = <<-EOQ
    select
      arn,
      arn as resource_id,
      arn as name,
      region,
      account_id,
      'aws' as cloud,
      'elbv2' as service,
      'aws_lb_listener' as resource_type,
      tags,
      jsonb_build_object(
        'load_balancer_arn', load_balancer_arn,
        'port', port,
        'protocol', protocol,
        'ssl_policy', ssl_policy,
        'default_actions', default_actions,
        'certificates', certificates,
        'alpn_policy', alpn_policy,
        'mutual_authentication', mutual_authentication
      ) as attributes,
      jsonb_build_object(
        'load_balancer', jsonb_build_object('type', 'aws_lb', 'arn', load_balancer_arn)
      ) as references
    from
      aws_ec2_load_balancer_listener
    order by
      arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_lb_application_inventory" {
  title = "AWS Application Load Balancer Inventory"
  query = query.aws_lb_application_inventory
}

control "aws_lb_network_inventory" {
  title = "AWS Network Load Balancer Inventory"
  query = query.aws_lb_network_inventory
}

control "aws_lb_target_group_inventory" {
  title = "AWS Load Balancer Target Group Inventory"
  query = query.aws_lb_target_group_inventory
}

control "aws_lb_listener_inventory" {
  title = "AWS Load Balancer Listener Inventory"
  query = query.aws_lb_listener_inventory
}

// Benchmark grouping all load balancer inventory queries
benchmark "aws_loadbalancer_inventory" {
  title       = "AWS Load Balancer Inventory"
  description = "Complete inventory of AWS load balancer resources"
  children = [
    control.aws_lb_application_inventory,
    control.aws_lb_network_inventory,
    control.aws_lb_target_group_inventory,
    control.aws_lb_listener_inventory
  ]
}
