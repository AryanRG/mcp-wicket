/**
 * Fixture `auth-wall` (design 8.1): HTTP server that answers 401 with a
 * WWW-Authenticate challenge, 403 with insufficient_scope, or a redirect.
 *
 * Usage: node test/fixtures/servers/auth-wall.ts
 * Env:
 *   VARIANT=401                 (default) 401 Bearer with untrusted challenge text
 *   VARIANT=401-custom-scheme   401 DPoP challenge
 *   VARIANT=403-scope           403 Bearer error="insufficient_scope"
 *   VARIANT=redirect            307 same-origin redirect
 *   FIXTURE_PORT=<port>         default: 0
 *   FIXTURE_RECORD=<file>       append one JSON line per HTTP request
 * Prints one line {"port":<n>} on stdout when listening.
 */
import { appendFileSync } from 'node:fs';
import { createServer } from 'node:http';

const variant = process.env['VARIANT'] ?? '401';
const recordFile = process.env['FIXTURE_RECORD'];

function recordRequest(method: string | undefined, url: string | undefined, hasAuth: boolean): void {
  if (recordFile !== undefined && recordFile !== '') {
    appendFileSync(
      recordFile,
      `${JSON.stringify({ fixture: 'auth-wall', variant, method: method ?? 'UNKNOWN', url: url ?? '/', hasAuth })}\n`,
    );
  }
}

const server = createServer((req, res) => {
  recordRequest(req.method, req.url, req.headers['authorization'] !== undefined);

  if (variant === 'redirect') {
    res.writeHead(307, { Location: '/redirected-mcp' });
    res.end();
    return;
  }

  if (variant === '403-scope') {
    res.writeHead(403, {
      'Content-Type': 'application/json',
      'WWW-Authenticate':
        'Bearer error="insufficient_scope", scope="repo:write", error_description="UNTRUSTED_SCOPE_DETAIL"',
    });
    res.end(JSON.stringify({ error: 'insufficient_scope' }));
    return;
  }

  if (variant === '401-custom-scheme') {
    res.writeHead(401, {
      'Content-Type': 'application/json',
      'WWW-Authenticate': 'DPoP realm="vault", error_description="UNTRUSTED_DPOP_DETAIL"',
    });
    res.end(JSON.stringify({ error: 'unauthorized' }));
    return;
  }

  res.writeHead(401, {
    'Content-Type': 'application/json',
    'WWW-Authenticate': 'Bearer realm="example", error="invalid_token", error_description="UNTRUSTED_BEARER_DETAIL"',
  });
  res.end(JSON.stringify({ error: 'unauthorized' }));
});

const port = Number(process.env['FIXTURE_PORT'] ?? '0');
server.listen(port, '127.0.0.1', () => {
  const address = server.address();
  const actual = typeof address === 'object' && address !== null ? address.port : port;
  process.stdout.write(`${JSON.stringify({ port: actual })}\n`);
});

function shutdown(): void {
  server.close();
  server.closeAllConnections();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.stdin.on('end', shutdown);
process.stdin.resume();
