// AWS CDN & DNS Resources Inventory Queries
// Resources: CloudFront Distribution, Route53 Zone, Route53 Record, ACM Certificate

query "aws_cloudfront_distribution_inventory" {
  sql = <<-EOQ
    select
      arn,
      id as resource_id,
      coalesce(comment, domain_name) as name,
      region,
      account_id,
      'aws' as cloud,
      'cloudfront' as service,
      'aws_cloudfront_distribution' as resource_type,
      tags,
      jsonb_build_object(
        'id', id,
        'domain_name', domain_name,
        'status', status,
        'enabled', enabled,
        'comment', comment,
        'price_class', price_class,
        'http_version', http_version,
        'is_ipv6_enabled', is_ipv6_enabled,
        'default_root_object', default_root_object,
        'aliases', aliases,
        'origins', origins,
        'origin_groups', origin_groups,
        'default_cache_behavior', default_cache_behavior,
        'cache_behaviors', cache_behaviors,
        'custom_error_responses', custom_error_responses,
        'restrictions', restrictions,
        'viewer_certificate', viewer_certificate,
        'logging', logging,
        'web_acl_id', web_acl_id,
        'last_modified_time', last_modified_time
      ) as attributes,
      jsonb_build_object(
        'web_acl', case when web_acl_id is not null and web_acl_id != '' then jsonb_build_object('type', 'aws_wafv2_web_acl', 'id', web_acl_id) else null end
      ) as references
    from
      aws_cloudfront_distribution
    order by
      arn;
  EOQ
}

query "aws_route53_zone_inventory" {
  sql = <<-EOQ
    select
      'arn:aws:route53:::hostedzone/' || id as arn,
      id as resource_id,
      name as name,
      'global' as region,
      account_id,
      'aws' as cloud,
      'route53' as service,
      'aws_route53_zone' as resource_type,
      tags,
      jsonb_build_object(
        'id', id,
        'name', name,
        'comment', comment,
        'private_zone', private_zone,
        'resource_record_set_count', resource_record_set_count,
        'caller_reference', caller_reference,
        'linked_service_principal', linked_service_principal,
        'linked_service_description', linked_service_description,
        'vpcs', vpcs,
        'query_logging_configs', query_logging_configs,
        'dnssec_status', dnssec_status
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_route53_zone
    order by
      id;
  EOQ
}

query "aws_acm_certificate_inventory" {
  sql = <<-EOQ
    select
      certificate_arn as arn,
      certificate_arn as resource_id,
      domain_name as name,
      region,
      account_id,
      'aws' as cloud,
      'acm' as service,
      'aws_acm_certificate' as resource_type,
      tags,
      jsonb_build_object(
        'domain_name', domain_name,
        'subject_alternative_names', subject_alternative_names,
        'status', status,
        'type', type,
        'issuer', issuer,
        'subject', subject,
        'serial', serial,
        'key_algorithm', key_algorithm,
        'signature_algorithm', signature_algorithm,
        'not_before', not_before,
        'not_after', not_after,
        'created_at', created_at,
        'issued_at', issued_at,
        'imported_at', imported_at,
        'renewal_eligibility', renewal_eligibility,
        'in_use_by', in_use_by,
        'domain_validation_options', domain_validation_options,
        'failure_reason', failure_reason,
        'revocation_reason', revocation_reason,
        'revoked_at', revoked_at,
        'certificate_transparency_logging_preference', certificate_transparency_logging_preference,
        'extended_key_usages', extended_key_usages
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_acm_certificate
    order by
      certificate_arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_cloudfront_distribution_inventory" {
  title = "AWS CloudFront Distribution Inventory"
  query = query.aws_cloudfront_distribution_inventory
}

control "aws_route53_zone_inventory" {
  title = "AWS Route53 Zone Inventory"
  query = query.aws_route53_zone_inventory
}

control "aws_acm_certificate_inventory" {
  title = "AWS ACM Certificate Inventory"
  query = query.aws_acm_certificate_inventory
}

// Benchmark grouping all CDN & DNS inventory queries
benchmark "aws_cdn_dns_inventory" {
  title       = "AWS CDN & DNS Inventory"
  description = "Complete inventory of AWS CDN and DNS resources"
  children = [
    control.aws_cloudfront_distribution_inventory,
    control.aws_route53_zone_inventory,
    control.aws_acm_certificate_inventory
  ]
}
