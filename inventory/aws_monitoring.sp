// AWS Monitoring & Security Resources Inventory Queries
// Resources: CloudWatch Alarm, KMS Key, Secrets Manager, SNS Topic, SQS Queue, Kinesis Stream

query "aws_cloudwatch_metric_alarm_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'cloudwatch' as service,
      'aws_cloudwatch_metric_alarm' as resource_type,
      tags,
      jsonb_build_object(
        'alarm_name', name,
        'alarm_description', alarm_description,
        'actions_enabled', actions_enabled,
        'alarm_actions', alarm_actions,
        'ok_actions', ok_actions,
        'insufficient_data_actions', insufficient_data_actions,
        'metric_name', metric_name,
        'namespace', namespace,
        'statistic', statistic,
        'extended_statistic', extended_statistic,
        'dimensions', dimensions,
        'period', period,
        'unit', unit,
        'evaluation_periods', evaluation_periods,
        'datapoints_to_alarm', datapoints_to_alarm,
        'threshold', threshold,
        'comparison_operator', comparison_operator,
        'treat_missing_data', treat_missing_data,
        'evaluate_low_sample_count_percentile', evaluate_low_sample_count_percentile,
        'metrics', metrics,
        'threshold_metric_id', threshold_metric_id,
        'state_value', state_value,
        'state_reason', state_reason,
        'state_reason_data', state_reason_data,
        'state_updated_timestamp', state_updated_timestamp,
        'state_transitioned_timestamp', state_transitioned_timestamp
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_cloudwatch_metric_alarm
    order by
      arn;
  EOQ
}

query "aws_kms_key_inventory" {
  sql = <<-EOQ
    select
      arn,
      id as resource_id,
      coalesce(aliases, '[]'::jsonb) ->> 0 as name,
      region,
      account_id,
      'aws' as cloud,
      'kms' as service,
      'aws_kms_key' as resource_type,
      tags,
      jsonb_build_object(
        'key_id', id,
        'key_state', key_state,
        'key_usage', key_usage,
        'key_spec', key_spec,
        'key_manager', key_manager,
        'origin', origin,
        'custom_key_store_id', custom_key_store_id,
        'cloud_hsm_cluster_id', cloud_hsm_cluster_id,
        'expiration_model', expiration_model,
        'deletion_date', deletion_date,
        'valid_to', valid_to,
        'creation_date', creation_date,
        'enabled', enabled,
        'description', description,
        'key_rotation_enabled', key_rotation_enabled,
        'aliases', aliases,
        'policy', policy,
        'policy_std', policy_std,
        'multi_region', multi_region,
        'multi_region_configuration', multi_region_configuration,
        'pending_deletion_window_in_days', pending_deletion_window_in_days,
        'mac_algorithms', mac_algorithms,
        'signing_algorithms', signing_algorithms,
        'encryption_algorithms', encryption_algorithms,
        'xks_key_configuration', xks_key_configuration
      ) as attributes,
      '{}'::jsonb as references
    from
      aws_kms_key
    where
      key_manager = 'CUSTOMER'  -- Only include customer managed keys
    order by
      arn;
  EOQ
}

query "aws_secretsmanager_secret_inventory" {
  sql = <<-EOQ
    select
      arn,
      name as resource_id,
      name as name,
      region,
      account_id,
      'aws' as cloud,
      'secretsmanager' as service,
      'aws_secretsmanager_secret' as resource_type,
      tags,
      jsonb_build_object(
        'name', name,
        'description', description,
        'kms_key_id', kms_key_id,
        'rotation_enabled', rotation_enabled,
        'rotation_lambda_arn', rotation_lambda_arn,
        'rotation_rules', rotation_rules,
        'last_rotated_date', last_rotated_date,
        'last_changed_date', last_changed_date,
        'last_accessed_date', last_accessed_date,
        'deleted_date', deleted_date,
        'owning_service', owning_service,
        'created_date', created_date,
        'primary_region', primary_region,
        'replication_status', replication_status,
        'policy', policy,
        'policy_std', policy_std
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_key_id) else null end,
        'rotation_lambda', case when rotation_lambda_arn is not null then jsonb_build_object('type', 'aws_lambda_function', 'arn', rotation_lambda_arn) else null end
      ) as references
    from
      aws_secretsmanager_secret
    order by
      arn;
  EOQ
}

query "aws_sns_topic_inventory" {
  sql = <<-EOQ
    select
      topic_arn as arn,
      title as resource_id,
      title as name,
      region,
      account_id,
      'aws' as cloud,
      'sns' as service,
      'aws_sns_topic' as resource_type,
      tags,
      jsonb_build_object(
        'topic_arn', topic_arn,
        'display_name', display_name,
        'owner', owner,
        'subscriptions_confirmed', subscriptions_confirmed,
        'subscriptions_deleted', subscriptions_deleted,
        'subscriptions_pending', subscriptions_pending,
        'policy', policy,
        'policy_std', policy_std,
        'delivery_policy', delivery_policy,
        'effective_delivery_policy', effective_delivery_policy,
        'kms_master_key_id', kms_master_key_id,
        'fifo_topic', fifo_topic,
        'content_based_deduplication', content_based_deduplication,
        'application_failure_feedback_role_arn', application_failure_feedback_role_arn,
        'application_success_feedback_role_arn', application_success_feedback_role_arn,
        'application_success_feedback_sample_rate', application_success_feedback_sample_rate,
        'firehose_failure_feedback_role_arn', firehose_failure_feedback_role_arn,
        'firehose_success_feedback_role_arn', firehose_success_feedback_role_arn,
        'firehose_success_feedback_sample_rate', firehose_success_feedback_sample_rate,
        'http_failure_feedback_role_arn', http_failure_feedback_role_arn,
        'http_success_feedback_role_arn', http_success_feedback_role_arn,
        'http_success_feedback_sample_rate', http_success_feedback_sample_rate,
        'lambda_failure_feedback_role_arn', lambda_failure_feedback_role_arn,
        'lambda_success_feedback_role_arn', lambda_success_feedback_role_arn,
        'lambda_success_feedback_sample_rate', lambda_success_feedback_sample_rate,
        'sqs_failure_feedback_role_arn', sqs_failure_feedback_role_arn,
        'sqs_success_feedback_role_arn', sqs_success_feedback_role_arn,
        'sqs_success_feedback_sample_rate', sqs_success_feedback_sample_rate
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_master_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_master_key_id) else null end
      ) as references
    from
      aws_sns_topic
    order by
      topic_arn;
  EOQ
}

query "aws_sqs_queue_inventory" {
  sql = <<-EOQ
    select
      queue_arn as arn,
      title as resource_id,
      title as name,
      region,
      account_id,
      'aws' as cloud,
      'sqs' as service,
      'aws_sqs_queue' as resource_type,
      tags,
      jsonb_build_object(
        'queue_arn', queue_arn,
        'queue_url', queue_url,
        'fifo_queue', fifo_queue,
        'content_based_deduplication', content_based_deduplication,
        'delay_seconds', delay_seconds,
        'max_message_size', max_message_size,
        'message_retention_seconds', message_retention_seconds,
        'receive_message_wait_time_seconds', receive_message_wait_time_seconds,
        'visibility_timeout_seconds', visibility_timeout_seconds,
        'policy', policy,
        'policy_std', policy_std,
        'redrive_policy', redrive_policy,
        'redrive_allow_policy', redrive_allow_policy,
        'kms_master_key_id', kms_master_key_id,
        'kms_data_key_reuse_period_seconds', kms_data_key_reuse_period_seconds,
        'sqs_managed_sse_enabled', sqs_managed_sse_enabled,
        'deduplication_scope', deduplication_scope,
        'fifo_throughput_limit', fifo_throughput_limit
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when kms_master_key_id is not null then jsonb_build_object('type', 'aws_kms_key', 'id', kms_master_key_id) else null end,
        'dead_letter_queue', case when redrive_policy ->> 'deadLetterTargetArn' is not null then jsonb_build_object('type', 'aws_sqs_queue', 'arn', redrive_policy ->> 'deadLetterTargetArn') else null end
      ) as references
    from
      aws_sqs_queue
    order by
      queue_arn;
  EOQ
}

query "aws_kinesis_stream_inventory" {
  sql = <<-EOQ
    select
      stream_arn as arn,
      stream_name as resource_id,
      stream_name as name,
      region,
      account_id,
      'aws' as cloud,
      'kinesis' as service,
      'aws_kinesis_stream' as resource_type,
      tags,
      jsonb_build_object(
        'stream_name', stream_name,
        'stream_status', stream_status,
        'stream_mode_details', stream_mode_details,
        'retention_period_hours', retention_period_hours,
        'shard_count', shard_count,
        'has_more_shards', has_more_shards,
        'shards', shards,
        'enhanced_monitoring', enhanced_monitoring,
        'encryption_type', encryption_type,
        'key_id', key_id,
        'stream_creation_timestamp', stream_creation_timestamp
      ) as attributes,
      jsonb_build_object(
        'kms_key', case when key_id is not null and key_id != '' then jsonb_build_object('type', 'aws_kms_key', 'id', key_id) else null end
      ) as references
    from
      aws_kinesis_stream
    order by
      stream_arn;
  EOQ
}

// Controls wrapping inventory queries
control "aws_cloudwatch_metric_alarm_inventory" {
  title = "AWS CloudWatch Metric Alarm Inventory"
  query = query.aws_cloudwatch_metric_alarm_inventory
}

control "aws_kms_key_inventory" {
  title = "AWS KMS Key Inventory"
  query = query.aws_kms_key_inventory
}

control "aws_secretsmanager_secret_inventory" {
  title = "AWS Secrets Manager Secret Inventory"
  query = query.aws_secretsmanager_secret_inventory
}

control "aws_sns_topic_inventory" {
  title = "AWS SNS Topic Inventory"
  query = query.aws_sns_topic_inventory
}

control "aws_sqs_queue_inventory" {
  title = "AWS SQS Queue Inventory"
  query = query.aws_sqs_queue_inventory
}

control "aws_kinesis_stream_inventory" {
  title = "AWS Kinesis Stream Inventory"
  query = query.aws_kinesis_stream_inventory
}

// Benchmark grouping all monitoring inventory queries
benchmark "aws_monitoring_inventory" {
  title       = "AWS Monitoring & Security Inventory"
  description = "Complete inventory of AWS monitoring and security resources"
  children = [
    control.aws_cloudwatch_metric_alarm_inventory,
    control.aws_kms_key_inventory,
    control.aws_secretsmanager_secret_inventory,
    control.aws_sns_topic_inventory,
    control.aws_sqs_queue_inventory,
    control.aws_kinesis_stream_inventory
  ]
}
