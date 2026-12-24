import type {
  AuditRecord,
  AuditWriter,
  CallPipeline,
  Logger,
  PathInspector,
  PipelineResult,
  SqlParser,
} from '../../src/contracts/ports.ts';
import type { Json, JsonObject } from '../../src/contracts/types.ts';

/** Keeps records in memory. `failNext` simulates a write failure (design 6.10). */
export class FakeAuditWriter implements AuditWriter {
  readonly records: AuditRecord[] = [];
  private failures = 0;
  private counter = 0;

  failNext(count = 1): void {
    this.failures += count;
  }

  write(record: AuditRecord): Promise<void> {
    if (this.failures > 0) {
      this.failures -= 1;
      return Promise.reject(new Error('fake audit failure'));
    }
    this.records.push(record);
    return Promise.resolve();
  }

  newReceiptId(): string {
    this.counter += 1;
    return `fake-receipt-${String(this.counter).padStart(6, '0')}`;
  }
}

type PipelineRequest = Parameters<CallPipeline['execute']>[0];

/** Scripted CallPipeline for Lane A work before B5 lands. Refuses unless scripted. */
export class FakeCallPipeline implements CallPipeline {
  readonly requests: PipelineRequest[] = [];
  private script: (req: PipelineRequest) => PipelineResult | Promise<PipelineResult> = () => ({
    kind: 'refused',
    code: 'POLICY_DENIED',
    message: 'Blocked by mcp-wicket (POLICY_DENIED, rule default): fake pipeline',
    receipt: 'fake-receipt',
  });

  respondWith(script: (req: PipelineRequest) => PipelineResult | Promise<PipelineResult>): void {
    this.script = script;
  }

  async execute(req: PipelineRequest): Promise<PipelineResult> {
    this.requests.push(req);
    return this.script(req);
  }
}

export type SqlParseResult = Awaited<ReturnType<SqlParser['parse']>>;

/** SqlParser fake: answers from a table, `unclear` for anything unknown. */
export class FakeSqlParser implements SqlParser {
  readonly inputs: string[] = [];
  private readonly answers = new Map<string, SqlParseResult>();

  set(sql: string, result: SqlParseResult): void {
    this.answers.set(sql, result);
  }

  setAst(sql: string, ast: Json): void {
    this.answers.set(sql, { ok: true, ast });
  }

  parse(sql: string): Promise<SqlParseResult> {
    this.inputs.push(sql);
    return Promise.resolve(this.answers.get(sql) ?? { ok: false, reason: 'unclear' });
  }
}

export type PathEntry = Awaited<ReturnType<PathInspector['inspect']>>;

/**
 * Virtual filesystem for path checks. Paths not in the map are `missing`,
 * like the `symlinks` map in a test suite (design 4.6).
 */
export class FakePathInspector implements PathInspector {
  readonly inspected: string[] = [];
  private readonly entries = new Map<string, PathEntry>();

  constructor(entries: Readonly<Record<string, PathEntry>> = {}) {
    for (const [path, entry] of Object.entries(entries)) this.entries.set(path, entry);
  }

  link(path: string, target: string): void {
    this.entries.set(path, { kind: 'symlink', target });
  }

  entry(path: string): void {
    this.entries.set(path, { kind: 'entry' });
  }

  error(path: string): void {
    this.entries.set(path, { kind: 'error' });
  }

  inspect(path: string): Promise<PathEntry> {
    this.inspected.push(path);
    return Promise.resolve(this.entries.get(path) ?? { kind: 'missing' });
  }
}

export interface LogLine {
  readonly level: 'error' | 'warn' | 'info' | 'debug';
  readonly message: string;
  readonly fields?: JsonObject;
}

export class FakeLogger implements Logger {
  readonly lines: LogLine[] = [];

  log(level: LogLine['level'], message: string, fields?: JsonObject): void {
    this.lines.push(fields === undefined ? { level, message } : { level, message, fields });
  }
}
