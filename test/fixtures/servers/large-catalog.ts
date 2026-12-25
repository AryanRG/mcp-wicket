/**
 * Fixture `large-catalog` (design 8.1): 150 realistic tools across 6 domains,
 * served over 5 paginated pages (30 tools per page) when run as a stdio MCP
 * server, and exported as structured data for catalog and search-quality tests.
 *
 * Includes intentional name collisions:
 * - Dotted vs underscored tool names on the same server (e.g. v1.get_status vs v1_get_status)
 * - Long tool names (>50 chars) sharing a common 41-character prefix
 * - Shared tool names across different servers (e.g. search, get_user)
 * - Mixed snake_case, camelCase, kebab-case, and dotted naming conventions
 *
 * Usage: node test/fixtures/servers/large-catalog.ts
 * Env:   FIXTURE_RECORD=<file>  append one JSON line per tool call
 *        PAGE_SIZE=<n>          override tools per page (default 30)
 */
import { pathToFileURL } from 'node:url';

import { ProtocolError, ProtocolErrorCode, Server } from '@modelcontextprotocol/server';
import type { Tool } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';

import type { JsonObject, ToolDefinition } from '../../../src/contracts/types.ts';
import { record } from './shared.ts';

export interface LargeCatalogServerSpec {
  readonly id: string;
  readonly summary: string;
  readonly tools: readonly ToolDefinition[];
}

function obj(properties: Record<string, JsonObject>, required: readonly string[] = []): JsonObject {
  return {
    type: 'object',
    properties,
    ...(required.length > 0 ? { required } : {}),
  };
}

const str: JsonObject = { type: 'string' };
const num: JsonObject = { type: 'number' };
const int: JsonObject = { type: 'integer' };
const bool: JsonObject = { type: 'boolean' };
const strArr: JsonObject = { type: 'array', items: { type: 'string' } };

function tool(
  name: string,
  title: string,
  description: string,
  properties: Record<string, JsonObject>,
  required: readonly string[] = [],
  opts: { readonly readOnly?: boolean; readonly hasOutput?: boolean } = {},
): ToolDefinition {
  return {
    name,
    title,
    description,
    inputSchema: obj(properties, required),
    ...(opts.hasOutput ? { outputSchema: { type: 'object', properties: { ok: bool } } } : {}),
    ...(opts.readOnly !== undefined ? { annotations: { readOnlyHint: opts.readOnly } } : {}),
  };
}

const GITHUB_TOOLS: readonly ToolDefinition[] = [
  tool(
    'create_pull_request',
    'Create Pull Request',
    'Open a new pull request between two branches in a GitHub repository. Supports draft mode and review requests.',
    { owner: str, repo: str, title: str, head: str, base: str, body: str, draft: bool },
    ['owner', 'repo', 'title', 'head', 'base'],
  ),
  tool(
    'getPullRequestDiff',
    'Get Pull Request Diff',
    'Fetch the unified code diff for an existing pull request. Useful for reviewing file changes line by line.',
    { owner: str, repo: str, pull_number: int },
    ['owner', 'repo', 'pull_number'],
    { readOnly: true },
  ),
  tool(
    'merge_pull_request',
    'Merge Pull Request',
    'Merge an approved pull request into its base branch using merge, squash, or rebase strategy.',
    { owner: str, repo: str, pull_number: int, merge_method: str, commit_title: str },
    ['owner', 'repo', 'pull_number'],
  ),
  tool(
    'list_pull_requests',
    'List Pull Requests',
    'List open or closed pull requests in a repository with optional branch and sort filters.',
    { owner: str, repo: str, state: str, base: str, head: str, per_page: int },
    ['owner', 'repo'],
    { readOnly: true },
  ),
  tool(
    'submit_pr_review',
    'Submit PR Review',
    'Submit an approval, comment, or change request review on a pull request.',
    { owner: str, repo: str, pull_number: int, event: str, body: str },
    ['owner', 'repo', 'pull_number', 'event'],
  ),
  tool(
    'create_issue',
    'Create Issue',
    'Create a new bug report or task issue in a GitHub repository with optional labels and assignees.',
    { owner: str, repo: str, title: str, body: str, labels: strArr, assignees: strArr },
    ['owner', 'repo', 'title'],
  ),
  tool(
    'get_issue',
    'Get Issue Details',
    'Retrieve the full description, state, labels, and assignees for a single GitHub issue.',
    { owner: str, repo: str, issue_number: int },
    ['owner', 'repo', 'issue_number'],
    { readOnly: true },
  ),
  tool(
    'list_issues',
    'List Repository Issues',
    'List issues in a repository filtered by state, labels, milestone, or assignee.',
    { owner: str, repo: str, state: str, labels: str, assignee: str },
    ['owner', 'repo'],
    { readOnly: true },
  ),
  tool(
    'add_issue_comment',
    'Add Issue Comment',
    'Post a markdown comment on an issue or pull request conversation thread.',
    { owner: str, repo: str, issue_number: int, body: str },
    ['owner', 'repo', 'issue_number', 'body'],
  ),
  tool(
    'close_issue',
    'Close Issue',
    'Close an open issue and optionally record the closing state reason such as completed or not_planned.',
    { owner: str, repo: str, issue_number: int, state_reason: str },
    ['owner', 'repo', 'issue_number'],
  ),
  tool(
    'create_branch',
    'Create Git Branch',
    'Create a new git branch reference pointing to a specified commit SHA in a repository.',
    { owner: str, repo: str, branch: str, from_sha: str },
    ['owner', 'repo', 'branch', 'from_sha'],
  ),
  tool(
    'delete_branch',
    'Delete Git Branch',
    'Permanently delete a branch reference from a remote GitHub repository.',
    { owner: str, repo: str, branch: str },
    ['owner', 'repo', 'branch'],
  ),
  tool(
    'list_commits',
    'List Commits',
    'List commit history on a branch or file path with optional author and date range filters.',
    { owner: str, repo: str, sha: str, path: str, author: str, since: str },
    ['owner', 'repo'],
    { readOnly: true },
  ),
  tool(
    'get_file_contents',
    'Get Repository File',
    'Read the contents of a file or directory listing from a GitHub repository at a given ref.',
    { owner: str, repo: str, path: str, ref: str },
    ['owner', 'repo', 'path'],
    { readOnly: true },
  ),
  tool(
    'create_release',
    'Create Release',
    'Publish a versioned GitHub release with a git tag, title, release notes, and draft or prerelease flags.',
    { owner: str, repo: str, tag_name: str, name: str, body: str, draft: bool, prerelease: bool },
    ['owner', 'repo', 'tag_name'],
  ),
  tool(
    'list_workflow_runs',
    'List CI Workflow Runs',
    'List recent GitHub Actions workflow runs and their build status for a repository or branch.',
    { owner: str, repo: str, workflow_id: str, branch: str, status: str },
    ['owner', 'repo'],
    { readOnly: true },
  ),
  tool(
    'rerun_workflow',
    'Rerun Failed Workflow',
    'Trigger a rerun of a failed GitHub Actions CI workflow run.',
    { owner: str, repo: str, run_id: int, failed_jobs_only: bool },
    ['owner', 'repo', 'run_id'],
  ),
  tool(
    'search',
    'Search Code on GitHub',
    'Search source code across GitHub repositories by keyword, language, or file extension.',
    { q: str, language: str, org: str, per_page: int },
    ['q'],
    { readOnly: true },
  ),
  tool(
    'get_user',
    'Get GitHub User Profile',
    'Fetch public profile information, bio, and organization memberships for a GitHub username.',
    { username: str },
    ['username'],
    { readOnly: true },
  ),
  tool(
    'add_labels',
    'Add Labels to Issue',
    'Apply one or more triage labels to an issue or pull request.',
    { owner: str, repo: str, issue_number: int, labels: strArr },
    ['owner', 'repo', 'issue_number', 'labels'],
  ),
  tool(
    'list_collaborators',
    'List Repository Collaborators',
    'List users who have read, write, or admin access permissions on a repository.',
    { owner: str, repo: str, affiliation: str },
    ['owner', 'repo'],
    { readOnly: true },
  ),
  tool(
    'v1.get_status',
    'Get Commit Status v1',
    'Read legacy v1 combined commit status checks for a git reference.',
    { owner: str, repo: str, ref: str },
    ['owner', 'repo', 'ref'],
    { readOnly: true },
  ),
  tool(
    'v1_get_status',
    'Get Repository Health Status',
    'Read repository health metrics and branch protection status summary.',
    { owner: str, repo: str },
    ['owner', 'repo'],
    { readOnly: true },
  ),
  tool(
    'export_organization_audit_events_with_extended_metadata_csv',
    'Export Audit Events CSV',
    'Export GitHub organization security audit log events in CSV spreadsheet format.',
    { org: str, since: str, until: str },
    ['org'],
    { readOnly: true },
  ),
  tool(
    'export_organization_audit_events_with_extended_metadata_json',
    'Export Audit Events JSON',
    'Export GitHub organization security audit log events in structured JSON format.',
    { org: str, since: str, until: str },
    ['org'],
    { readOnly: true },
  ),
];

const POSTGRES_TOOLS: readonly ToolDefinition[] = [
  tool(
    'query',
    'Run SQL Query',
    'Execute a read-only SQL SELECT statement against the PostgreSQL analytics database and return rows.',
    { sql: str, max_rows: int },
    ['sql'],
    { readOnly: true, hasOutput: true },
  ),
  tool(
    'explain_plan',
    'Explain Query Plan',
    'Inspect the PostgreSQL execution planner cost estimate and join strategy for a SQL query without running it.',
    { sql: str, format: str, verbose: bool },
    ['sql'],
    { readOnly: true },
  ),
  tool(
    'list_tables',
    'List Database Tables',
    'List all relational tables and views within a PostgreSQL schema.',
    { schema: str },
    [],
    { readOnly: true },
  ),
  tool(
    'describe_table',
    'Describe Table Schema',
    'Inspect columns, data types, nullability, defaults, and foreign keys of a database table.',
    { schema: str, table: str },
    ['table'],
    { readOnly: true },
  ),
  tool(
    'table_sizes',
    'Check Table Storage Sizes',
    'Report disk usage, row count estimates, and TOAST storage sizes for tables in a schema.',
    { schema: str, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'list_indexes',
    'List Table Indexes',
    'Show index definitions, uniqueness, and scan usage counters for a PostgreSQL table.',
    { schema: str, table: str },
    ['table'],
    { readOnly: true },
  ),
  tool(
    'unused_indexes',
    'Find Unused Indexes',
    'Identify B-tree and GIN indexes that have zero index scans and waste disk space.',
    { min_size_mb: num, schema: str },
    [],
    { readOnly: true },
  ),
  tool(
    'slow_queries',
    'Find Slow Queries',
    'Retrieve the slowest SQL statements from pg_stat_statements ranked by mean or total execution time.',
    { limit: int, min_mean_ms: num },
    [],
    { readOnly: true },
  ),
  tool(
    'listActiveConnections',
    'List Active Database Connections',
    'Inspect currently running queries, idle sessions, client addresses, and wait events from pg_stat_activity.',
    { state: str, database: str },
    [],
    { readOnly: true },
  ),
  tool(
    'check_locks',
    'Inspect Database Locks',
    'List blocking and waiting lock chains across active PostgreSQL transactions.',
    { blocking_only: bool },
    [],
    { readOnly: true },
  ),
  tool(
    'vacuum_status',
    'Check Vacuum and Bloat Status',
    'Report dead tuple counts, last autovacuum timestamps, and freeze age for database tables.',
    { schema: str, table: str },
    [],
    { readOnly: true },
  ),
  tool(
    'replication_lag',
    'Check Replication Lag',
    'Measure streaming WAL replication delay in bytes and seconds for read replicas.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'list_schemas',
    'List Database Schemas',
    'List all namespaces and their owners inside the connected PostgreSQL database.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'list_extensions',
    'List Installed Extensions',
    'List installed PostgreSQL extensions such as pgvector, postgis, and pg_trgm with version numbers.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'list_roles',
    'List Database Roles',
    'List PostgreSQL user roles, login privileges, and group memberships.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'list_views',
    'List Views and Materialized Views',
    'List standard views and materialized views along with refresh status in a schema.',
    { schema: str },
    [],
    { readOnly: true },
  ),
  tool(
    'table_constraints',
    'List Table Constraints',
    'Show primary keys, unique constraints, check constraints, and foreign key relationships on a table.',
    { schema: str, table: str },
    ['table'],
    { readOnly: true },
  ),
  tool(
    'sample_rows',
    'Sample Table Rows',
    'Fetch a small preview sample of rows from a table to understand column formatting.',
    { schema: str, table: str, limit: int },
    ['table'],
    { readOnly: true },
  ),
  tool(
    'cache_hit_ratio',
    'Check Buffer Cache Hit Ratio',
    'Calculate shared buffer cache hit ratio for tables and indexes to diagnose disk IO pressure.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'database_settings',
    'Show Database Configuration',
    'Inspect PostgreSQL tuning parameters such as work_mem, shared_buffers, and max_connections.',
    { name_prefix: str },
    [],
    { readOnly: true },
  ),
  tool(
    'cancel_query',
    'Cancel Running Query',
    'Send a polite cancel signal to stop a long-running query by backend process ID.',
    { pid: int },
    ['pid'],
  ),
  tool(
    'list_triggers',
    'List Table Triggers',
    'List BEFORE and AFTER triggers attached to a table and their trigger functions.',
    { schema: str, table: str },
    ['table'],
    { readOnly: true },
  ),
  tool(
    'list_sequences',
    'List Sequences',
    'Inspect sequence current values, increments, and exhaustion headroom.',
    { schema: str },
    [],
    { readOnly: true },
  ),
  tool(
    'list_partitions',
    'List Table Partitions',
    'List child partition tables and range or list partition bounds for a partitioned parent table.',
    { schema: str, parent_table: str },
    ['parent_table'],
    { readOnly: true },
  ),
  tool(
    'connection_pool_stats',
    'Connection Pool Statistics',
    'Summarize connection counts grouped by application name, role, and session state.',
    {},
    [],
    { readOnly: true },
  ),
];

const FILES_TOOLS: readonly ToolDefinition[] = [
  tool(
    'read_file',
    'Read File Contents',
    'Read UTF-8 text from a local file path with optional line offset and line limit.',
    { path: str, start_line: int, max_lines: int },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'write_file',
    'Write File Contents',
    'Create or overwrite a local file with the provided UTF-8 text content.',
    { path: str, content: str },
    ['path', 'content'],
  ),
  tool(
    'patch_file',
    'Apply Text Patch to File',
    'Replace an exact target snippet inside a source file with updated text.',
    { path: str, old_text: str, new_text: str },
    ['path', 'old_text', 'new_text'],
  ),
  tool('delete_file', 'Delete File', 'Remove a single file from the workspace filesystem.', { path: str }, ['path']),
  tool(
    'move_file',
    'Move or Rename File',
    'Move or rename a file or directory from a source path to a destination path.',
    { source: str, destination: str },
    ['source', 'destination'],
  ),
  tool(
    'copy_file',
    'Copy File',
    'Duplicate a file from a source path to a new destination path.',
    { source: str, destination: str, overwrite: bool },
    ['source', 'destination'],
  ),
  tool(
    'list_directory',
    'List Directory Entries',
    'List immediate files and subdirectories inside a directory path with sizes and types.',
    { path: str, show_hidden: bool },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'directory_tree',
    'Inspect Directory Tree',
    'Render a nested folder hierarchy tree up to a maximum depth.',
    { path: str, max_depth: int },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'find_files',
    'Find Files by Glob Pattern',
    'Locate file paths matching a glob pattern such as **/*.ts inside a workspace root.',
    { root: str, pattern: str, max_results: int },
    ['root', 'pattern'],
    { readOnly: true },
  ),
  tool(
    'grep_content',
    'Search Text Inside Files',
    'Search for a literal string or pattern across text files in a directory and return matching line numbers.',
    { root: str, query: str, include_glob: str, case_sensitive: bool },
    ['root', 'query'],
    { readOnly: true },
  ),
  tool(
    'search',
    'Search Workspace Files',
    'Quickly search filenames and paths matching keywords in the workspace.',
    { query: str, root: str },
    ['query'],
    { readOnly: true },
  ),
  tool(
    'file_stat',
    'Get File Metadata',
    'Return file size in bytes, permissions mode, modification time, and symlink target status.',
    { path: str },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'file_checksum',
    'Compute File Checksum',
    'Calculate the SHA-256 cryptographic digest of a local file for integrity verification.',
    { path: str, algorithm: str },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'tail_log',
    'Tail End of Log File',
    'Read the last N lines of a log file to inspect recent runtime output.',
    { path: str, lines: int },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'head_file',
    'Read First Lines of File',
    'Read the first N lines from the top of a text or CSV file.',
    { path: str, lines: int },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'diff_files',
    'Diff Two Files',
    'Produce a unified line-by-line diff comparing two local text files.',
    { left_path: str, right_path: str, context_lines: int },
    ['left_path', 'right_path'],
    { readOnly: true },
  ),
  tool(
    'create_directory',
    'Create Directory',
    'Create a new folder and any missing parent directories.',
    { path: str, recursive: bool },
    ['path'],
  ),
  tool(
    'append_file',
    'Append Text to File',
    'Append text lines to the end of an existing file without replacing prior contents.',
    { path: str, content: str },
    ['path', 'content'],
  ),
  tool(
    'count_lines',
    'Count Lines and Words',
    'Count total lines, words, and byte length of a file.',
    { path: str },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'disk_usage',
    'Measure Directory Disk Usage',
    'Calculate total disk space consumed by files under a directory.',
    { path: str },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'create_archive',
    'Create Tarball Archive',
    'Bundle files and directories into a compressed .tar.gz archive.',
    { sources: strArr, output_path: str },
    ['sources', 'output_path'],
  ),
  tool(
    'list_archive',
    'List Archive Contents',
    'Inspect file paths and sizes stored inside a zip or tar.gz archive without extracting.',
    { archive_path: str },
    ['archive_path'],
    { readOnly: true },
  ),
  tool(
    'watch_changes',
    'List Recently Modified Files',
    'Find files modified within the last N minutes under a workspace directory.',
    { root: str, since_minutes: int },
    ['root'],
    { readOnly: true },
  ),
  tool(
    'read_json',
    'Read and Parse JSON File',
    'Read a JSON configuration or manifest file and extract an optional key path.',
    { path: str, key_path: str },
    ['path'],
    { readOnly: true },
  ),
  tool(
    'set_permissions',
    'Change File Mode Permissions',
    'Update POSIX octal file permissions such as 0600 or 0755 on a local file.',
    { path: str, mode: str },
    ['path', 'mode'],
  ),
];

const K8S_TOOLS: readonly ToolDefinition[] = [
  tool(
    'list_pods',
    'List Kubernetes Pods',
    'List pods in a Kubernetes namespace with phase, readiness, and restart counts.',
    { namespace: str, label_selector: str, field_selector: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'get_pod_logs',
    'Get Pod Container Logs',
    'Fetch stdout and stderr logs from a pod container, including previous crashed container logs.',
    { namespace: str, pod: str, container: str, tail_lines: int, previous: bool },
    ['namespace', 'pod'],
    { readOnly: true },
  ),
  tool(
    'describe_pod',
    'Describe Pod Details',
    'Show full pod specification, container statuses, probes, volumes, and recent warning events.',
    { namespace: str, pod: str },
    ['namespace', 'pod'],
    { readOnly: true },
  ),
  tool(
    'delete_pod',
    'Delete Pod',
    'Delete a pod so its controller recreates a fresh instance.',
    { namespace: str, pod: str, grace_period_seconds: int },
    ['namespace', 'pod'],
  ),
  tool(
    'list_deployments',
    'List Deployments',
    'List Kubernetes deployments in a namespace with desired, updated, and available replica counts.',
    { namespace: str, label_selector: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'scale_deployment',
    'Scale Deployment Replicas',
    'Change the desired replica count of a Kubernetes deployment up or down.',
    { namespace: str, deployment: str, replicas: int },
    ['namespace', 'deployment', 'replicas'],
  ),
  tool(
    'rollout-status',
    'Check Deployment Rollout Status',
    'Watch or query whether a Kubernetes deployment rollout has completed or stalled.',
    { namespace: str, deployment: str },
    ['namespace', 'deployment'],
    { readOnly: true },
  ),
  tool(
    'rollout-restart',
    'Restart Deployment Rollout',
    'Trigger a rolling restart of all pods belonging to a Kubernetes deployment.',
    { namespace: str, deployment: str },
    ['namespace', 'deployment'],
  ),
  tool(
    'rollout-undo',
    'Rollback Deployment Revision',
    'Roll back a Kubernetes deployment to a previous revision after a bad release.',
    { namespace: str, deployment: str, to_revision: int },
    ['namespace', 'deployment'],
  ),
  tool(
    'list_namespaces',
    'List Cluster Namespaces',
    'List all namespaces configured in the Kubernetes cluster.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'list_services',
    'List Kubernetes Services',
    'List ClusterIP, NodePort, and LoadBalancer services and their exposed ports in a namespace.',
    { namespace: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'list_ingresses',
    'List Ingress Routes',
    'List HTTP and TLS ingress hostnames, paths, and backend service routing rules.',
    { namespace: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'get_configmap',
    'Get ConfigMap Data',
    'Read non-sensitive configuration keys stored in a Kubernetes ConfigMap.',
    { namespace: str, name: str },
    ['namespace', 'name'],
    { readOnly: true },
  ),
  tool(
    'list_secrets_metadata',
    'List Secret Names and Keys',
    'List Kubernetes Secret names, types, and key names without returning secret values.',
    { namespace: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'list_events',
    'List Cluster Events',
    'Fetch recent warning and normal Kubernetes scheduling, OOMKilled, and image pull events.',
    { namespace: str, involved_object: str, type: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'node_metrics',
    'Get Node CPU and Memory Metrics',
    'Inspect CPU and memory utilization across Kubernetes worker nodes.',
    { node: str },
    [],
    { readOnly: true },
  ),
  tool(
    'pod_metrics',
    'Get Pod Resource Usage',
    'Measure real-time CPU cores and memory consumption for pods in a namespace.',
    { namespace: str, pod: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'list_nodes',
    'List Cluster Nodes',
    'List Kubernetes nodes with readiness conditions, kernel versions, and taints.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'list_cronjobs',
    'List Scheduled CronJobs',
    'List Kubernetes CronJobs, cron schedules, suspension flags, and last execution times.',
    { namespace: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'trigger_cronjob',
    'Trigger Manual Job from CronJob',
    'Create an immediate one-off Kubernetes Job from an existing CronJob template.',
    { namespace: str, cronjob: str },
    ['namespace', 'cronjob'],
  ),
  tool(
    'list_jobs',
    'List Batch Jobs',
    'List completed, active, and failed batch Jobs in a Kubernetes namespace.',
    { namespace: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'list_pvcs',
    'List Persistent Volume Claims',
    'List PersistentVolumeClaims, storage classes, capacity, and bind status.',
    { namespace: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'list_hpas',
    'List Horizontal Pod Autoscalers',
    'Inspect autoscaler min and max replicas, target CPU metrics, and current scaling decisions.',
    { namespace: str },
    ['namespace'],
    { readOnly: true },
  ),
  tool(
    'cordon_node',
    'Cordon Worker Node',
    'Mark a Kubernetes node as unschedulable before maintenance.',
    { node: str },
    ['node'],
  ),
  tool(
    'check_endpoints',
    'Inspect Service Endpoints',
    'List ready and unready backend pod IP endpoints backing a Kubernetes Service.',
    { namespace: str, service: str },
    ['namespace', 'service'],
    { readOnly: true },
  ),
];

const SLACK_TOOLS: readonly ToolDefinition[] = [
  tool(
    'list_channels',
    'List Slack Channels',
    'List public and private Slack workspace channels with member counts and topics.',
    { types: str, exclude_archived: bool, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'post_message',
    'Send Slack Message',
    'Post a text or markdown message to a Slack channel or direct message conversation.',
    { channel: str, text: str, unfurl_links: bool },
    ['channel', 'text'],
  ),
  tool(
    'reply_thread',
    'Reply in Slack Thread',
    'Post a threaded reply under an existing Slack message identified by channel and thread timestamp.',
    { channel: str, thread_ts: str, text: str, broadcast: bool },
    ['channel', 'thread_ts', 'text'],
  ),
  tool(
    'search',
    'Search Slack Messages',
    'Search message history across Slack channels by keyword, sender, or date range.',
    { query: str, sort: str, count: int },
    ['query'],
    { readOnly: true },
  ),
  tool(
    'channel_history',
    'Read Channel Message History',
    'Retrieve recent messages posted in a Slack channel ordered by timestamp.',
    { channel: str, oldest: str, latest: str, limit: int },
    ['channel'],
    { readOnly: true },
  ),
  tool(
    'thread_replies',
    'Read Thread Replies',
    'Fetch all reply messages belonging to a Slack conversation thread.',
    { channel: str, thread_ts: str, limit: int },
    ['channel', 'thread_ts'],
    { readOnly: true },
  ),
  tool(
    'add_reaction',
    'Add Emoji Reaction',
    'Add an emoji reaction such as thumbsup or white_check_mark to a Slack message.',
    { channel: str, timestamp: str, emoji: str },
    ['channel', 'timestamp', 'emoji'],
  ),
  tool(
    'remove_reaction',
    'Remove Emoji Reaction',
    'Remove a previously added emoji reaction from a Slack message.',
    { channel: str, timestamp: str, emoji: str },
    ['channel', 'timestamp', 'emoji'],
  ),
  tool(
    'pin_message',
    'Pin Message to Channel',
    'Pin an important announcement or runbook message to a Slack channel.',
    { channel: str, timestamp: str },
    ['channel', 'timestamp'],
  ),
  tool(
    'list_pins',
    'List Pinned Messages',
    'List all messages currently pinned in a Slack channel.',
    { channel: str },
    ['channel'],
    { readOnly: true },
  ),
  tool(
    'list_users',
    'List Workspace Users',
    'List Slack workspace members with display names, titles, and active status.',
    { limit: int, include_deactivated: bool },
    [],
    { readOnly: true },
  ),
  tool(
    'get_user',
    'Get Slack User Profile',
    'Look up a Slack user profile, timezone, and email by user ID or handle.',
    { user_id: str },
    ['user_id'],
    { readOnly: true },
  ),
  tool(
    'lookup_user_by_email',
    'Find Slack User by Email',
    'Find a Slack user account matching a corporate email address.',
    { email: str },
    ['email'],
    { readOnly: true },
  ),
  tool(
    'create_channel',
    'Create Slack Channel',
    'Create a new public or private channel for a project or incident room.',
    { name: str, is_private: bool, description: str },
    ['name'],
  ),
  tool(
    'archive_channel',
    'Archive Slack Channel',
    'Archive an inactive or resolved incident Slack channel.',
    { channel: str },
    ['channel'],
  ),
  tool(
    'invite_to_channel',
    'Invite Users to Channel',
    'Add one or more workspace members to a Slack channel.',
    { channel: str, user_ids: strArr },
    ['channel', 'user_ids'],
  ),
  tool(
    'set_channel_topic',
    'Update Channel Topic',
    'Set the banner topic text displayed at the top of a Slack channel.',
    { channel: str, topic: str },
    ['channel', 'topic'],
  ),
  tool(
    'schedule_message',
    'Schedule Future Message',
    'Queue a Slack message to be delivered at a specific Unix timestamp.',
    { channel: str, text: str, post_at: int },
    ['channel', 'text', 'post_at'],
  ),
  tool(
    'delete_message',
    'Delete Slack Message',
    'Delete a previously sent message from a Slack channel.',
    { channel: str, timestamp: str },
    ['channel', 'timestamp'],
  ),
  tool(
    'update_message',
    'Edit Slack Message',
    'Edit the text of an existing Slack message in place.',
    { channel: str, timestamp: str, text: str },
    ['channel', 'timestamp', 'text'],
  ),
  tool(
    'upload_snippet',
    'Upload Code Snippet',
    'Share a syntax-highlighted text or log snippet into a Slack channel.',
    { channel: str, filename: str, content: str, title: str },
    ['channel', 'filename', 'content'],
  ),
  tool(
    'list_bookmarks',
    'List Channel Bookmarks',
    'List saved dashboard links and runbook bookmarks pinned to a channel header.',
    { channel: str },
    ['channel'],
    { readOnly: true },
  ),
  tool(
    'add_reminder',
    'Create Slack Reminder',
    'Set a reminder notification for a user at a natural language time or timestamp.',
    { text: str, time: str, user_id: str },
    ['text', 'time'],
  ),
  tool(
    'list_usergroups',
    'List User Groups and On-Call Handles',
    'List Slack @team handles and their current member lists.',
    { include_users: bool },
    [],
    { readOnly: true },
  ),
  tool(
    'set_user_status',
    'Update User Status',
    'Set your Slack presence status text, emoji, and optional expiration time.',
    { status_text: str, status_emoji: str, expiration: int },
    ['status_text'],
  ),
];

const STRIPE_TOOLS: readonly ToolDefinition[] = [
  tool(
    'create_customer',
    'Create Stripe Customer',
    'Create a new billing customer record with email, name, and optional metadata.',
    { email: str, name: str, description: str },
    ['email'],
  ),
  tool(
    'get_customer',
    'Get Customer Record',
    'Retrieve billing details, default payment method, and balance for a Stripe customer ID.',
    { customer_id: str },
    ['customer_id'],
    { readOnly: true },
  ),
  tool(
    'list_customers',
    'List Billing Customers',
    'List Stripe customers optionally filtered by email address.',
    { email: str, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'create_invoice',
    'Create Draft Invoice',
    'Create a new draft billing invoice for a customer with optional memo and due date.',
    { customer_id: str, collection_method: str, days_until_due: int, description: str },
    ['customer_id'],
  ),
  tool(
    'finalize_invoice',
    'Finalize Draft Invoice',
    'Finalize a draft invoice so it becomes open and ready for customer payment.',
    { invoice_id: str },
    ['invoice_id'],
  ),
  tool(
    'list_invoices',
    'List Customer Invoices',
    'List paid, open, draft, or void invoices for a customer or billing period.',
    { customer_id: str, status: str, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'void_invoice',
    'Void Open Invoice',
    'Void an unpaid open invoice so the customer is no longer charged.',
    { invoice_id: str },
    ['invoice_id'],
  ),
  tool(
    'refund_charge',
    'Issue Payment Refund',
    'Issue a full or partial refund back to the customer for a completed payment charge or payment intent.',
    { payment_intent: str, charge_id: str, amount_cents: int, reason: str },
    [],
  ),
  tool(
    'list_charges',
    'List Payment Charges',
    'List recent card and bank payment charges with status and receipt URLs.',
    { customer_id: str, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'createPaymentIntent',
    'Create Payment Intent',
    'Initialize a new payment intent for a specified amount and currency to collect funds.',
    { amount_cents: int, currency: str, customer_id: str, description: str },
    ['amount_cents', 'currency'],
  ),
  tool(
    'list_subscriptions',
    'List Active Subscriptions',
    'List recurring billing subscriptions filtered by customer, plan price, or status.',
    { customer_id: str, status: str, price_id: str },
    [],
    { readOnly: true },
  ),
  tool(
    'create_subscription',
    'Create Recurring Subscription',
    'Subscribe a customer to a recurring price plan with optional trial period days.',
    { customer_id: str, price_id: str, trial_period_days: int },
    ['customer_id', 'price_id'],
  ),
  tool(
    'cancel_subscription',
    'Cancel Subscription',
    'Cancel a customer subscription immediately or at the end of the current billing period.',
    { subscription_id: str, at_period_end: bool },
    ['subscription_id'],
  ),
  tool(
    'update_subscription',
    'Change Subscription Plan',
    'Upgrade or downgrade a subscription to a different price tier or seat quantity.',
    { subscription_id: str, price_id: str, quantity: int },
    ['subscription_id'],
  ),
  tool(
    'create_coupon',
    'Create Discount Coupon',
    'Create a percentage or fixed-amount promotional discount coupon for checkout or invoices.',
    { percent_off: num, amount_off: int, currency: str, duration: str, name: str },
    ['duration'],
  ),
  tool(
    'list_coupons',
    'List Discount Coupons',
    'List active promotional discount coupons and redemption limits.',
    { limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'get_balance',
    'Get Account Balance',
    'Check available and pending merchant funds across currencies in the Stripe account.',
    {},
    [],
    { readOnly: true },
  ),
  tool(
    'list_payouts',
    'List Bank Payouts',
    'List scheduled and completed payouts transferred to the merchant bank account.',
    { status: str, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'list_disputes',
    'List Chargeback Disputes',
    'List open and resolved customer card chargeback disputes requiring evidence.',
    { status: str, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'list_events',
    'List Webhook Billing Events',
    'Inspect recent Stripe API webhook events such as invoice.paid and charge.failed.',
    { event_type: str, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'list_products',
    'List Billing Products',
    'List active product catalog items configured in Stripe Billing.',
    { active: bool, limit: int },
    [],
    { readOnly: true },
  ),
  tool(
    'list_prices',
    'List Product Prices',
    'List recurring and one-time price objects attached to a Stripe product.',
    { product_id: str, active: bool },
    [],
    { readOnly: true },
  ),
  tool(
    'list_payment_methods',
    'List Customer Payment Methods',
    'List saved credit cards and ACH payment methods attached to a customer account.',
    { customer_id: str, type: str },
    ['customer_id'],
    { readOnly: true },
  ),
  tool(
    'v2.list.items',
    'List Invoice Line Items v2',
    'List granular invoice line items using the v2 dotted billing endpoint.',
    { invoice_id: str, limit: int },
    ['invoice_id'],
    { readOnly: true },
  ),
  tool(
    'v2_list_items',
    'List Price Catalog Items',
    'List billable SKU items from the internal billing catalog.',
    { category: str, limit: int },
    [],
    { readOnly: true },
  ),
];

export const LARGE_CATALOG_SERVERS: readonly LargeCatalogServerSpec[] = [
  {
    id: 'github',
    summary: 'GitHub repositories, pull requests, issues, releases, and CI workflows',
    tools: GITHUB_TOOLS,
  },
  {
    id: 'postgres',
    summary: 'PostgreSQL analytics database queries, schemas, indexes, locks, and performance',
    tools: POSTGRES_TOOLS,
  },
  {
    id: 'files',
    summary: 'Local workspace filesystem reading, editing, searching, diffs, and archives',
    tools: FILES_TOOLS,
  },
  {
    id: 'k8s',
    summary: 'Kubernetes cluster pods, deployments, rollouts, logs, events, and nodes',
    tools: K8S_TOOLS,
  },
  {
    id: 'slack',
    summary: 'Slack channels, messages, threads, reactions, users, and reminders',
    tools: SLACK_TOOLS,
  },
  {
    id: 'stripe',
    summary: 'Stripe billing customers, invoices, refunds, subscriptions, payouts, and disputes',
    tools: STRIPE_TOOLS,
  },
];

/** Flat list of all 150 tools with server-prefixed names when served by a single mock upstream. */
export const LARGE_CATALOG_SINGLE_SERVER_TOOLS: readonly ToolDefinition[] = (() => {
  const flat: ToolDefinition[] = [];
  for (const server of LARGE_CATALOG_SERVERS) {
    for (const def of server.tools) {
      // Preserve intentional same-server collisions (v1.get_status vs v1_get_status, v2.list.items vs v2_list_items,
      // and the two >50-char audit export tools) by prefixing with server ID using "_".
      flat.push({
        ...def,
        name: `${server.id}_${def.name}`,
      });
    }
  }
  return flat;
})();

export function startLargeCatalogStdioServer(pageSize = 30): void {
  const effectivePageSize = Math.max(1, pageSize);
  const toolsByName = new Map<string, ToolDefinition>(LARGE_CATALOG_SINGLE_SERVER_TOOLS.map((def) => [def.name, def]));

  serveStdio(({ era }) => {
    const server = new Server(
      { name: 'mock-large-catalog', version: '1.0.0' },
      { capabilities: { tools: { listChanged: false } } },
    );

    server.setRequestHandler('tools/list', (request) => {
      const rawCursor = request.params?.cursor;
      let startIndex = 0;
      if (typeof rawCursor === 'string' && rawCursor.startsWith('page:')) {
        const parsed = Number.parseInt(rawCursor.slice('page:'.length), 10);
        if (Number.isFinite(parsed) && parsed >= 0) {
          startIndex = parsed;
        }
      }

      const slice = LARGE_CATALOG_SINGLE_SERVER_TOOLS.slice(startIndex, startIndex + effectivePageSize);
      const nextIndex = startIndex + slice.length;
      const sdkTools: Tool[] = slice.map((def) => ({
        name: def.name,
        ...(def.title !== undefined ? { title: def.title } : {}),
        ...(def.description !== undefined ? { description: def.description } : {}),
        inputSchema: def.inputSchema as Tool['inputSchema'],
        ...(def.outputSchema !== undefined
          ? { outputSchema: def.outputSchema as NonNullable<Tool['outputSchema']> }
          : {}),
        ...(def.annotations !== undefined ? { annotations: def.annotations as NonNullable<Tool['annotations']> } : {}),
      }));

      return {
        tools: sdkTools,
        ...(nextIndex < LARGE_CATALOG_SINGLE_SERVER_TOOLS.length ? { nextCursor: `page:${String(nextIndex)}` } : {}),
      };
    });

    server.setRequestHandler('tools/call', (request) => {
      const name = request.params.name;
      const args = (request.params.arguments ?? {}) as Record<string, unknown>;
      record({ fixture: 'large-catalog', era, tool: name, args });
      if (!toolsByName.has(name)) {
        throw new ProtocolError(ProtocolErrorCode.InvalidParams, `unknown tool: ${name}`);
      }
      return { content: [{ type: 'text', text: JSON.stringify({ tool: name, ok: true }) }] };
    });

    return server;
  });
}

const isEntrypoint = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  const envPageSize = process.env['PAGE_SIZE'];
  const parsed = envPageSize !== undefined ? Number.parseInt(envPageSize, 10) : 30;
  startLargeCatalogStdioServer(Number.isFinite(parsed) && parsed > 0 ? parsed : 30);
}
