import { describe, expect, it } from 'vitest';

import { createCanonicalToolId } from '../../../src/catalog/names.ts';
import { ToolSearchIndex, splitIdentifierTokens } from '../../../src/catalog/search.ts';
import type { CatalogTool, ToolDefinition } from '../../../src/contracts/types.ts';
import { FakePolicyEngine } from '../../fakes/index.ts';

function makeTool(server: string, def: ToolDefinition, state: 'available' | 'quarantined' = 'available'): CatalogTool {
  return {
    id: createCanonicalToolId(server, def.name),
    server,
    definition: def,
    definitionHash: `sha256:${server}-${def.name}`,
    state,
    ...(state === 'quarantined' ? { quarantineReason: 'changed' as const } : {}),
    allowUnknownArguments: false,
  };
}

describe('catalog/search', () => {
  it('splits identifiers on _, -, ., punctuation, and camelCase boundaries', () => {
    expect(splitIdentifierTokens('create_pull_request')).toEqual(['create', 'pull', 'request']);
    expect(splitIdentifierTokens('getPullRequestDiff')).toEqual(['get', 'Pull', 'Request', 'Diff']);
    expect(splitIdentifierTokens('parseHTMLDocument')).toEqual(['parse', 'HTML', 'Document']);
    expect(splitIdentifierTokens('XMLHttpRequest')).toEqual(['XML', 'Http', 'Request']);
    expect(splitIdentifierTokens('k8s.rollout-status')).toEqual(['k8s', 'rollout', 'status']);
    expect(splitIdentifierTokens('listS3Buckets')).toEqual(['list', 'S3', 'Buckets']);
  });

  it('splits long uppercase runs in linear time without quadratic regex backtracking', () => {
    const longUpper = 'A'.repeat(50_000);
    const started = performance.now();
    const tokens = splitIdentifierTokens(longUpper);
    const elapsedMs = performance.now() - started;

    expect(tokens).toEqual([longUpper]);
    expect(elapsedMs).toBeLessThan(250);
  });

  it('ranks exact canonical ID and exact tool name matches before BM25 matches', () => {
    const policy = new FakePolicyEngine();
    const index = new ToolSearchIndex();
    const tools = [
      makeTool('github', {
        name: 'create_issue_comment',
        description: 'Add a comment to a create_issue ticket.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool('github', {
        name: 'create_issue',
        description: 'Open a bug report.',
        inputSchema: { type: 'object', properties: { title: { type: 'string' } }, required: ['title'] },
      }),
      makeTool('linear', {
        name: 'create_issue',
        description: 'Create a Linear engineering issue.',
        inputSchema: { type: 'object', properties: { title: { type: 'string' } }, required: ['title'] },
      }),
    ];

    index.rebuild(tools, new Map(), policy);

    // Exact canonical ID puts linear.create_issue strictly first
    const byCanonical = index.search('linear.create_issue');
    expect(byCanonical.tools[0]?.id).toBe('linear.create_issue');

    // Exact tool name puts both exact tool names first, tie-broken deterministically by canonical ID
    const byToolName = index.search('create_issue');
    expect(byToolName.tools.slice(0, 2).map((t) => t.id)).toEqual(['github.create_issue', 'linear.create_issue']);
  });

  it('applies field boosts: tool name > title/server summary > description/params', () => {
    const policy = new FakePolicyEngine();
    const index = new ToolSearchIndex();
    const tools = [
      makeTool('alpha', {
        name: 'generic_action',
        title: 'Generic Action',
        description: 'Performs a deployment check on widgets.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool('beta', {
        name: 'other_action',
        title: 'Deployment Helper',
        description: 'Helper utility.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool('gamma', {
        name: 'scale_deployment',
        title: 'Scale Workloads',
        description: 'Adjust replica counts.',
        inputSchema: { type: 'object', properties: {} },
      }),
    ];

    index.rebuild(tools, new Map([['delta', 'deployment platform']]), policy);

    const res = index.search('deployment');
    expect(res.tools.map((t) => t.id)).toEqual(['gamma.scale_deployment', 'beta.other_action', 'alpha.generic_action']);
  });

  it('supports prefix matching for >=3 chars and fuzzy 1-edit matching for >=5 chars only', () => {
    const policy = new FakePolicyEngine();
    const index = new ToolSearchIndex();
    const tools = [
      makeTool('k8s', {
        name: 'list_deployments',
        description: 'List Kubernetes deployments.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool('k8s', {
        name: 'list_pods',
        description: 'List Kubernetes pods.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool('stripe', {
        name: 'list_invoices',
        description: 'List billing invoices.',
        inputSchema: { type: 'object', properties: {} },
      }),
    ];

    index.rebuild(tools, new Map(), policy);

    // Prefix >= 3 chars matches
    expect(index.search('depl').tools.map((t) => t.id)).toContain('k8s.list_deployments');
    // Prefix < 3 chars does not prefix-match
    expect(index.search('de').tools).toEqual([]);

    // Fuzzy 1 edit on >= 5 chars ("invoces" -> "invoices" is edit distance 1) matches
    expect(index.search('invoces').tools.map((t) => t.id)).toContain('stripe.list_invoices');
    // Edit distance 2 ("invoce" -> "invoices") does NOT match when fuzzy allows 1 edit
    expect(index.search('invoce').tools).toEqual([]);
    // Fuzzy on < 5 chars ("pdds" -> "pods" is 4 chars) does NOT fuzzy-match
    expect(index.search('pdds').tools).toEqual([]);
  });

  it('excludes quarantined and fully denied tools from indexing and search results', () => {
    const policy = new FakePolicyEngine();
    policy.setOutlook('github.delete_repo', 'deny');
    policy.setOutlook('github.get_issue', 'allow');
    policy.setOutlook('github.create_issue', 'confirm');

    const index = new ToolSearchIndex();
    const tools = [
      makeTool('github', {
        name: 'delete_repo',
        description: 'Delete a GitHub repository.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool(
        'github',
        {
          name: 'drifted_tool',
          description: 'Changed definition.',
          inputSchema: { type: 'object', properties: {} },
        },
        'quarantined',
      ),
      makeTool('github', {
        name: 'get_issue',
        description: 'Get issue details.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool('github', {
        name: 'create_issue',
        description: 'Create issue.',
        inputSchema: { type: 'object', properties: {} },
      }),
    ];

    index.rebuild(tools, new Map(), policy);

    expect(index.size).toBe(2);
    expect(index.search('github.delete_repo').tools.map((t) => t.id)).not.toContain('github.delete_repo');
    expect(index.search('delete_repo').tools).toEqual([]);
    expect(index.search('github.drifted_tool').tools.map((t) => t.id)).not.toContain('github.drifted_tool');
    expect(index.search('drifted_tool').tools).toEqual([]);
    expect(index.search('issue').tools.map((t) => ({ id: t.id, policy: t.policy }))).toEqual(
      expect.arrayContaining([
        { id: 'github.get_issue', policy: 'allow' },
        { id: 'github.create_issue', policy: 'confirm' },
      ]),
    );
  });

  it('truncates indexed descriptions at 4,096 characters', () => {
    const policy = new FakePolicyEngine();
    const index = new ToolSearchIndex();
    const paddedDescription = `${'normal text '.repeat(350)} ultrasecretneedle`;
    expect(paddedDescription.indexOf('ultrasecretneedle')).toBeGreaterThan(4_096);

    const tools = [
      makeTool('docs', {
        name: 'read_doc',
        description: paddedDescription,
        inputSchema: { type: 'object', properties: {} },
      }),
    ];

    index.rebuild(tools, new Map(), policy);
    expect(index.search('ultrasecretneedle').tools).toEqual([]);
    expect(index.search('normal').tools.map((t) => t.id)).toEqual(['docs.read_doc']);
  });

  it('breaks equal scores deterministically by canonical ID and lists servers on empty results', () => {
    const policy = new FakePolicyEngine();
    const index = new ToolSearchIndex();
    const tools = [
      makeTool('zeta', {
        name: 'ping',
        description: 'Ping server.',
        inputSchema: { type: 'object', properties: {} },
      }),
      makeTool('alpha', {
        name: 'ping',
        description: 'Ping server.',
        inputSchema: { type: 'object', properties: {} },
      }),
    ];

    index.rebuild(tools, new Map(), policy);

    const hits = index.search('ping');
    expect(hits.tools.map((t) => t.id)).toEqual(['alpha.ping', 'zeta.ping']);

    const empty = index.search('nonexistentxyz', {
      availableServers: ['zeta', 'alpha', 'beta'],
      loadingServers: ['beta'],
    });
    expect(empty).toEqual({
      tools: [],
      total: 0,
      availableServers: ['alpha', 'beta', 'zeta'],
      loadingServers: ['beta'],
    });
  });

  it('indexes server summaries and top-level parameter names', () => {
    const policy = new FakePolicyEngine();
    const index = new ToolSearchIndex();
    const tools = [
      makeTool('warehouse', {
        name: 'run',
        description: 'Execute statement.',
        inputSchema: {
          type: 'object',
          properties: { sql_statement: { type: 'string' }, timeout_ms: { type: 'integer' } },
          required: ['sql_statement'],
        },
      }),
    ];

    index.rebuild(tools, new Map([['warehouse', 'Analytics PostgreSQL database']]), policy);

    expect(index.search('analytics').tools[0]?.id).toBe('warehouse.run');
    expect(index.search('sql_statement').tools[0]?.id).toBe('warehouse.run');
    expect(index.search('sql_statement').tools[0]?.required).toEqual(['sql_statement']);
  });
});
