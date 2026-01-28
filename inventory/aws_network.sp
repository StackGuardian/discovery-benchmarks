// AWS Networking Resources Inventory Queries
// Resources: VPC, Subnet, Route Table, Internet Gateway, NAT Gateway, Security Group,
//            Network ACL, Elastic IP, VPC Endpoint, VPC Peering, Transit Gateway

query "aws_vpc_inventory" {
  sql = <<-EOQ
    select
      arn,
      vpc_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_vpc' as resource_type,
      tags,
      jsonb_build_object(
        'cidr_block', cidr_block,
        'instance_tenancy', instance_tenancy,
        'dhcp_options_id', dhcp_options_id,
        'state', state,
        'owner_id', owner_id,
        'cidr_block_association_set', cidr_block_association_set,
        'ipv6_cidr_block_association_set', ipv6_cidr_block_association_set,
        'is_default', is_default
      ) as attributes,
      jsonb_build_object(
        'dhcp_options_id', case when dhcp_options_id is not null then jsonb_build_object('type', 'aws_vpc_dhcp_options', 'id', dhcp_options_id) else null end
      ) as references
    from
      aws_vpc
    order by
      arn;
  EOQ
}

query "aws_subnet_inventory" {
  sql = <<-EOQ
    select
      subnet_arn as arn,
      subnet_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_subnet' as resource_type,
      tags,
      jsonb_build_object(
        'vpc_id', vpc_id,
        'cidr_block', cidr_block,
        'availability_zone', availability_zone,
        'availability_zone_id', availability_zone_id,
        'available_ip_address_count', available_ip_address_count,
        'default_for_az', default_for_az,
        'map_public_ip_on_launch', map_public_ip_on_launch,
        'map_customer_owned_ip_on_launch', map_customer_owned_ip_on_launch,
        'assign_ipv6_address_on_creation', assign_ipv6_address_on_creation,
        'state', state,
        'owner_id', owner_id,
        'ipv6_cidr_block_association_set', ipv6_cidr_block_association_set
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_vpc_subnet
    order by
      subnet_arn;
  EOQ
}

query "aws_route_table_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':route-table/' || route_table_id as arn,
      route_table_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_route_table' as resource_type,
      tags,
      jsonb_build_object(
        'vpc_id', vpc_id,
        'routes', routes,
        'associations', associations,
        'propagating_vgws', propagating_vgws,
        'owner_id', owner_id
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_vpc_route_table
    order by
      route_table_id;
  EOQ
}

query "aws_internet_gateway_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':internet-gateway/' || internet_gateway_id as arn,
      internet_gateway_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_internet_gateway' as resource_type,
      tags,
      jsonb_build_object(
        'attachments', attachments,
        'owner_id', owner_id
      ) as attributes,
      jsonb_build_object(
        'vpc_id', case
          when jsonb_array_length(attachments) > 0
          then jsonb_build_object('type', 'aws_vpc', 'id', attachments -> 0 ->> 'VpcId')
          else null
        end
      ) as references
    from
      aws_vpc_internet_gateway
    order by
      internet_gateway_id;
  EOQ
}

query "aws_nat_gateway_inventory" {
  sql = <<-EOQ
    select
      arn,
      nat_gateway_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_nat_gateway' as resource_type,
      tags,
      jsonb_build_object(
        'vpc_id', vpc_id,
        'subnet_id', subnet_id,
        'state', state,
        'nat_gateway_addresses', nat_gateway_addresses,
        'create_time', create_time,
        'delete_time', delete_time,
        'failure_code', failure_code,
        'failure_message', failure_message,
        'provisioned_bandwidth', provisioned_bandwidth
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id),
        'subnet_id', jsonb_build_object('type', 'aws_subnet', 'id', subnet_id)
      ) as references
    from
      aws_vpc_nat_gateway
    order by
      arn;
  EOQ
}

query "aws_security_group_inventory" {
  sql = <<-EOQ
    select
      arn,
      group_id as resource_id,
      group_name as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_security_group' as resource_type,
      tags,
      jsonb_build_object(
        'vpc_id', vpc_id,
        'group_name', group_name,
        'description', description,
        'ip_permissions', ip_permissions,
        'ip_permissions_egress', ip_permissions_egress,
        'owner_id', owner_id
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_vpc_security_group
    order by
      arn;
  EOQ
}

query "aws_network_acl_inventory" {
  sql = <<-EOQ
    select
      arn,
      network_acl_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_network_acl' as resource_type,
      tags,
      jsonb_build_object(
        'vpc_id', vpc_id,
        'is_default', is_default,
        'entries', entries,
        'associations', associations,
        'owner_id', owner_id
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_vpc_network_acl
    order by
      arn;
  EOQ
}

query "aws_eip_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':elastic-ip/' || allocation_id as arn,
      allocation_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_eip' as resource_type,
      tags,
      jsonb_build_object(
        'public_ip', public_ip,
        'private_ip_address', private_ip_address,
        'domain', domain,
        'association_id', association_id,
        'instance_id', instance_id,
        'network_interface_id', network_interface_id,
        'network_border_group', network_border_group,
        'public_ipv4_pool', public_ipv4_pool,
        'customer_owned_ip', customer_owned_ip,
        'customer_owned_ipv4_pool', customer_owned_ipv4_pool
      ) as attributes,
      jsonb_build_object(
        'instance_id', case when instance_id is not null then jsonb_build_object('type', 'aws_instance', 'id', instance_id) else null end,
        'network_interface_id', case when network_interface_id is not null then jsonb_build_object('type', 'aws_network_interface', 'id', network_interface_id) else null end
      ) as references
    from
      aws_vpc_eip
    order by
      allocation_id;
  EOQ
}

query "aws_vpc_endpoint_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':vpc-endpoint/' || vpc_endpoint_id as arn,
      vpc_endpoint_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_vpc_endpoint' as resource_type,
      tags,
      jsonb_build_object(
        'vpc_id', vpc_id,
        'service_name', service_name,
        'vpc_endpoint_type', vpc_endpoint_type,
        'state', state,
        'policy_document', policy_document,
        'route_table_ids', route_table_ids,
        'subnet_ids', subnet_ids,
        'groups', groups,
        'private_dns_enabled', private_dns_enabled,
        'requester_managed', requester_managed,
        'network_interface_ids', network_interface_ids,
        'dns_entries', dns_entries,
        'creation_timestamp', creation_timestamp,
        'owner_id', owner_id
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id)
      ) as references
    from
      aws_vpc_endpoint
    order by
      vpc_endpoint_id;
  EOQ
}

query "aws_vpc_peering_connection_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':vpc-peering-connection/' || id as arn,
      id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'vpc' as service,
      'aws_vpc_peering_connection' as resource_type,
      tags,
      jsonb_build_object(
        'accepter_vpc_info', accepter_vpc_info,
        'requester_vpc_info', requester_vpc_info,
        'status_code', status_code,
        'status_message', status_message,
        'expiration_time', expiration_time
      ) as attributes,
      jsonb_build_object(
        'accepter_vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', accepter_vpc_info ->> 'VpcId'),
        'requester_vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', requester_vpc_info ->> 'VpcId')
      ) as references
    from
      aws_vpc_peering_connection
    order by
      id;
  EOQ
}

query "aws_transit_gateway_inventory" {
  sql = <<-EOQ
    select
      transit_gateway_arn as arn,
      transit_gateway_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_ec2_transit_gateway' as resource_type,
      tags,
      jsonb_build_object(
        'state', state,
        'description', description,
        'amazon_side_asn', amazon_side_asn,
        'auto_accept_shared_attachments', auto_accept_shared_attachments,
        'default_route_table_association', default_route_table_association,
        'default_route_table_propagation', default_route_table_propagation,
        'dns_support', dns_support,
        'vpn_ecmp_support', vpn_ecmp_support,
        'association_default_route_table_id', association_default_route_table_id,
        'propagation_default_route_table_id', propagation_default_route_table_id,
        'owner_id', owner_id,
        'creation_time', creation_time
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_ec2_transit_gateway
    order by
      transit_gateway_arn;
  EOQ
}

query "aws_network_interface_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:ec2:' || region || ':' || account_id || ':network-interface/' || network_interface_id as arn,
      network_interface_id as resource_id,
      coalesce(tags ->> 'Name', title) as name,
      region,
      account_id,
      'aws' as cloud,
      'ec2' as service,
      'aws_network_interface' as resource_type,
      tags,
      jsonb_build_object(
        'vpc_id', vpc_id,
        'subnet_id', subnet_id,
        'availability_zone', availability_zone,
        'description', description,
        'mac_address', mac_address,
        'private_ip_address', private_ip_address,
        'private_dns_name', private_dns_name,
        'private_ip_addresses', private_ip_addresses,
        'ipv6_addresses', ipv6_addresses,
        'interface_type', interface_type,
        'status', status,
        'source_dest_check', source_dest_check,
        'requester_id', requester_id,
        'requester_managed', requester_managed,
        'groups', groups,
        'attachment', attachment,
        'association', association,
        'owner_id', owner_id
      ) as attributes,
      jsonb_build_object(
        'vpc_id', jsonb_build_object('type', 'aws_vpc', 'id', vpc_id),
        'subnet_id', jsonb_build_object('type', 'aws_subnet', 'id', subnet_id)
      ) as references
    from
      aws_ec2_network_interface
    order by
      network_interface_id;
  EOQ
}

// Controls wrapping inventory queries
control "aws_vpc_inventory" {
  title = "AWS VPC Inventory"
  query = query.aws_vpc_inventory
}

control "aws_subnet_inventory" {
  title = "AWS Subnet Inventory"
  query = query.aws_subnet_inventory
}

control "aws_route_table_inventory" {
  title = "AWS Route Table Inventory"
  query = query.aws_route_table_inventory
}

control "aws_internet_gateway_inventory" {
  title = "AWS Internet Gateway Inventory"
  query = query.aws_internet_gateway_inventory
}

control "aws_nat_gateway_inventory" {
  title = "AWS NAT Gateway Inventory"
  query = query.aws_nat_gateway_inventory
}

control "aws_security_group_inventory" {
  title = "AWS Security Group Inventory"
  query = query.aws_security_group_inventory
}

control "aws_network_acl_inventory" {
  title = "AWS Network ACL Inventory"
  query = query.aws_network_acl_inventory
}

control "aws_eip_inventory" {
  title = "AWS Elastic IP Inventory"
  query = query.aws_eip_inventory
}

control "aws_vpc_endpoint_inventory" {
  title = "AWS VPC Endpoint Inventory"
  query = query.aws_vpc_endpoint_inventory
}

control "aws_vpc_peering_connection_inventory" {
  title = "AWS VPC Peering Connection Inventory"
  query = query.aws_vpc_peering_connection_inventory
}

control "aws_transit_gateway_inventory" {
  title = "AWS Transit Gateway Inventory"
  query = query.aws_transit_gateway_inventory
}

control "aws_network_interface_inventory" {
  title = "AWS Network Interface Inventory"
  query = query.aws_network_interface_inventory
}

// Benchmark grouping all network inventory queries
benchmark "aws_network_inventory" {
  title       = "AWS Network Inventory"
  description = "Complete inventory of AWS networking resources"
  children = [
    control.aws_vpc_inventory,
    control.aws_subnet_inventory,
    control.aws_route_table_inventory,
    control.aws_internet_gateway_inventory,
    control.aws_nat_gateway_inventory,
    control.aws_security_group_inventory,
    control.aws_network_acl_inventory,
    control.aws_eip_inventory,
    control.aws_vpc_endpoint_inventory,
    control.aws_vpc_peering_connection_inventory,
    control.aws_transit_gateway_inventory,
    control.aws_network_interface_inventory
  ]
}
