/**
 * Committed realistic search-quality query fixture (docs/design.md section 5.6).
 *
 * 66 realistic queries across 150 tools (6 servers x 25 tools), split strictly
 * into 44 tuned queries (2/3) and 22 held-out queries (1/3). Written before any
 * tuning of the MiniSearch index.
 */

export type QuerySplit = 'tuned' | 'held_out';

export interface SearchQualityQuery {
  readonly id: string;
  readonly split: QuerySplit;
  readonly query: string;
  readonly server?: string;
  readonly expectedTool: string;
}

export const SEARCH_QUALITY_QUERIES: readonly SearchQualityQuery[] = [
  // === TUNED SPLIT (44 queries = 2/3) ===

  // GitHub (8 tuned)
  { id: 't01', split: 'tuned', query: 'open a draft pull request', expectedTool: 'github.create_pull_request' },
  { id: 't02', split: 'tuned', query: 'unified code diff for pull request', expectedTool: 'github.getPullRequestDiff' },
  { id: 't03', split: 'tuned', query: 'squash merge approved pull request', expectedTool: 'github.merge_pull_request' },
  {
    id: 't04',
    split: 'tuned',
    query: 'post markdown comment on issue thread',
    expectedTool: 'github.add_issue_comment',
  },
  { id: 't05', split: 'tuned', query: 'publish versioned release with git tag', expectedTool: 'github.create_release' },
  { id: 't06', split: 'tuned', query: 'rerun failed github actions workflow', expectedTool: 'github.rerun_workflow' },
  { id: 't07', split: 'tuned', query: 'apply triage labels to issue', expectedTool: 'github.add_labels' },
  {
    id: 't08',
    split: 'tuned',
    query: 'export organization audit log csv',
    expectedTool: 'github.export_organization_audit_events_with_extended_metadata_csv',
  },

  // PostgreSQL (7 tuned)
  { id: 't09', split: 'tuned', query: 'run read-only sql select query', expectedTool: 'postgres.query' },
  { id: 't10', split: 'tuned', query: 'explain execution plan join strategy', expectedTool: 'postgres.explain_plan' },
  {
    id: 't11',
    split: 'tuned',
    query: 'inspect columns data types foreign keys',
    expectedTool: 'postgres.describe_table',
  },
  {
    id: 't12',
    split: 'tuned',
    query: 'find slowest sql statements pg_stat_statements',
    expectedTool: 'postgres.slow_queries',
  },
  {
    id: 't13',
    split: 'tuned',
    query: 'check blocking locks across transactions',
    expectedTool: 'postgres.check_locks',
  },
  {
    id: 't14',
    split: 'tuned',
    query: 'measure streaming wal replication delay',
    expectedTool: 'postgres.replication_lag',
  },
  { id: 't15', split: 'tuned', query: 'dead tuples autovacuum bloat status', expectedTool: 'postgres.vacuum_status' },

  // Files (7 tuned)
  { id: 't16', split: 'tuned', query: 'read local file lines', expectedTool: 'files.read_file' },
  { id: 't17', split: 'tuned', query: 'apply exact text patch to source file', expectedTool: 'files.patch_file' },
  { id: 't18', split: 'tuned', query: 'find files matching glob pattern', expectedTool: 'files.find_files' },
  { id: 't19', split: 'tuned', query: 'grep text inside source files', expectedTool: 'files.grep_content' },
  { id: 't20', split: 'tuned', query: 'compute sha256 file checksum', expectedTool: 'files.file_checksum' },
  { id: 't21', split: 'tuned', query: 'tail last lines of log file', expectedTool: 'files.tail_log' },
  { id: 't22', split: 'tuned', query: 'compare unified diff of two local files', expectedTool: 'files.diff_files' },

  // Kubernetes (8 tuned)
  { id: 't23', split: 'tuned', query: 'fetch crashed pod container logs', expectedTool: 'k8s.get_pod_logs' },
  { id: 't24', split: 'tuned', query: 'scale deployment replicas count', expectedTool: 'k8s.scale_deployment' },
  { id: 't25', split: 'tuned', query: 'check kubernetes rollout status', expectedTool: 'k8s.rollout-status' },
  { id: 't26', split: 'tuned', query: 'rolling restart deployment pods', expectedTool: 'k8s.rollout-restart' },
  { id: 't27', split: 'tuned', query: 'rollback deployment to previous revision', expectedTool: 'k8s.rollout-undo' },
  { id: 't28', split: 'tuned', query: 'list oomkilled cluster warning events', expectedTool: 'k8s.list_events' },
  { id: 't29', split: 'tuned', query: 'node cpu memory utilization metrics', expectedTool: 'k8s.node_metrics' },
  { id: 't30', split: 'tuned', query: 'trigger manual job from cronjob', expectedTool: 'k8s.trigger_cronjob' },

  // Slack (7 tuned)
  { id: 't31', split: 'tuned', query: 'post message to slack channel', expectedTool: 'slack.post_message' },
  { id: 't32', split: 'tuned', query: 'reply in slack thread', expectedTool: 'slack.reply_thread' },
  { id: 't33', split: 'tuned', query: 'add emoji reaction to slack message', expectedTool: 'slack.add_reaction' },
  {
    id: 't34',
    split: 'tuned',
    query: 'find slack user by corporate email',
    expectedTool: 'slack.lookup_user_by_email',
  },
  {
    id: 't35',
    split: 'tuned',
    query: 'schedule future slack message timestamp',
    expectedTool: 'slack.schedule_message',
  },
  {
    id: 't36',
    split: 'tuned',
    query: 'upload syntax highlighted code snippet slack',
    expectedTool: 'slack.upload_snippet',
  },
  {
    id: 't37',
    split: 'tuned',
    query: 'archive resolved incident slack channel',
    expectedTool: 'slack.archive_channel',
  },

  // Stripe (7 tuned)
  { id: 't38', split: 'tuned', query: 'issue partial refund for payment charge', expectedTool: 'stripe.refund_charge' },
  { id: 't39', split: 'tuned', query: 'finalize draft billing invoice', expectedTool: 'stripe.finalize_invoice' },
  {
    id: 't40',
    split: 'tuned',
    query: 'cancel customer recurring subscription',
    expectedTool: 'stripe.cancel_subscription',
  },
  { id: 't41', split: 'tuned', query: 'create promotional discount coupon', expectedTool: 'stripe.create_coupon' },
  { id: 't42', split: 'tuned', query: 'list customer chargeback disputes', expectedTool: 'stripe.list_disputes' },
  { id: 't43', split: 'tuned', query: 'check stripe merchant account balance', expectedTool: 'stripe.get_balance' },
  { id: 't44', split: 'tuned', query: 'stripe.createPaymentIntent', expectedTool: 'stripe.createPaymentIntent' },

  // === HELD-OUT SPLIT (22 queries = 1/3, never used for tuning) ===

  // Exact IDs, camelCase, typos (>=5 chars), prefixes (>=3 chars), server filters, and natural tasks
  { id: 'h01', split: 'held_out', query: 'github.get_issue', expectedTool: 'github.get_issue' },
  { id: 'h02', split: 'held_out', query: 'submit pull reqeust review', expectedTool: 'github.submit_pr_review' },
  { id: 'h03', split: 'held_out', query: 'delete remote git branch', expectedTool: 'github.delete_branch' },
  {
    id: 'h04',
    split: 'held_out',
    query: 'list ci workflw runs',
    server: 'github',
    expectedTool: 'github.list_workflow_runs',
  },
  { id: 'h05', split: 'held_out', query: 'find unused database indexes', expectedTool: 'postgres.unused_indexes' },
  { id: 'h06', split: 'held_out', query: 'listActiveConnections', expectedTool: 'postgres.listActiveConnections' },
  { id: 'h07', split: 'held_out', query: 'shared buffer cache hit ratio', expectedTool: 'postgres.cache_hit_ratio' },
  {
    id: 'h08',
    split: 'held_out',
    query: 'cancel long running backend pid',
    server: 'postgres',
    expectedTool: 'postgres.cancel_query',
  },
  { id: 'h09', split: 'held_out', query: 'move or rename workspace file', expectedTool: 'files.move_file' },
  { id: 'h10', split: 'held_out', query: 'nested directory tree hierarchy', expectedTool: 'files.directory_tree' },
  { id: 'h11', split: 'held_out', query: 'bundle files into tarball archive', expectedTool: 'files.create_archive' },
  { id: 'h12', split: 'held_out', query: 'change posix octal file permissions', expectedTool: 'files.set_permissions' },
  { id: 'h13', split: 'held_out', query: 'list pods by label_selector', server: 'k8s', expectedTool: 'k8s.list_pods' },
  { id: 'h14', split: 'held_out', query: 'cordon worker node maintenance', expectedTool: 'k8s.cordon_node' },
  { id: 'h15', split: 'held_out', query: 'horizontal pod autoscaler replicas', expectedTool: 'k8s.list_hpas' },
  { id: 'h16', split: 'held_out', query: 'list ingress hostnames tls routing', expectedTool: 'k8s.list_ingresses' },
  { id: 'h17', split: 'held_out', query: 'read recent slack channle history', expectedTool: 'slack.channel_history' },
  { id: 'h18', split: 'held_out', query: 'pin announcement message to channel', expectedTool: 'slack.pin_message' },
  {
    id: 'h19',
    split: 'held_out',
    query: 'list on-call usergroups handles',
    server: 'slack',
    expectedTool: 'slack.list_usergroups',
  },
  { id: 'h20', split: 'held_out', query: 'void unpaid open invoce', expectedTool: 'stripe.void_invoice' },
  {
    id: 'h21',
    split: 'held_out',
    query: 'list bank payoits transferred',
    server: 'stripe',
    expectedTool: 'stripe.list_payouts',
  },
  {
    id: 'h22',
    split: 'held_out',
    query: 'upgrade subscription plan seat quantity',
    expectedTool: 'stripe.update_subscription',
  },
];
