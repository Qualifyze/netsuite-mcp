// Smoke test: the tool list must not depend on auth state, and a slow login must
// not hold the authenticate call open. Uses only local fakes, no real NetSuite.
// Run: npm test   (takes ~50s because of the login wait)
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, chmod, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const tmp = await mkdtemp(join(tmpdir(), 'ns-mcp-'));
const sessions = join(tmp, 'sessions');
const acct = join(sessions, 'TEST123');
const bin = join(tmp, 'bin');
await mkdir(acct, { recursive: true });
await mkdir(bin);
// Fake browser launcher so the test never opens a real browser.
for (const name of ['open', 'xdg-open']) {
  await writeFile(join(bin, name), '#!/bin/sh\nexit 0\n');
  await chmod(join(bin, name), 0o755);
}
const port = 55900 + Math.floor(Math.random() * 90);

async function connect() {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(root, 'src/index.js')],
    env: {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      NETSUITE_SESSIONS_DIR: sessions,
      NETSUITE_ACCOUNT_ID: 'TEST123',
      NETSUITE_CLIENT_ID: 'fake-client',
      OAUTH_CALLBACK_PORT: String(port),
    },
    stderr: 'ignore',
  });
  const client = new Client({ name: 'smoke', version: '1' }, { capabilities: {} });
  await client.connect(transport);
  return client;
}
const names = async c => (await c.listTools()).tools.map(t => t.name);

// 0. Fresh machine (never logged in, nothing saved): the shipped snapshot is listed.
let c = await connect();
let listed = await names(c);
assert.ok(listed.includes('ns_runCustomSuiteQL') && listed.length > 10, listed.join(','));
await c.close();

// 1. Logged out, saved tool list present: real tools are listed anyway.
await writeFile(join(acct, 'tools.json'), JSON.stringify([
  { name: 'ns_runCustomSuiteQL', description: 'fake', inputSchema: { type: 'object', properties: {} } },
]));
c = await connect();
assert.deepEqual(await names(c), ['ns_runCustomSuiteQL', 'netsuite_authenticate', 'netsuite_logout']);

// 1b. Bad accountId from tool arguments is rejected before any browser/shell use.
let bad = await c.callTool({ name: 'netsuite_authenticate', arguments: { accountId: 'x"; touch /tmp/pwn; "' } });
assert.equal(bad.isError, true);

// 2. Calling a real tool while logged out returns a clear error, not a crash.
let r = await c.callTool({ name: 'ns_runCustomSuiteQL', arguments: {} });
assert.equal(r.isError, true);
assert.match(r.content[0].text, /netsuite_authenticate/);

// 3. Slow login: authenticate returns "pending" instead of hanging.
r = await c.callTool({ name: 'netsuite_authenticate', arguments: {} }, undefined, { timeout: 120000 });
assert.match(r.content[0].text, /retry your request/);

// 4. Second authenticate while the first is still pending is refused cleanly.
r = await c.callTool({ name: 'netsuite_authenticate', arguments: {} });
assert.match(r.content[0].text, /already in progress/);
assert.match(r.content[0].text, /https:\/\/TEST123\.app\.netsuite\.com/);

// 5. A late login failure (user denies in the browser) must not kill the server.
await fetch(`http://localhost:${port}/callback?error=access_denied`).catch(() => {});
await new Promise(res => setTimeout(res, 500));
assert.deepEqual(await names(c), ['ns_runCustomSuiteQL', 'netsuite_authenticate', 'netsuite_logout']);

// 6. Logged in but the tool fetch fails: the saved list is still served.
// Tokens carry no accountId, so the fetch fails locally before any network call.
await writeFile(join(acct, 'session.json'), JSON.stringify({
  authenticated: true,
  config: { accountId: 'TEST123', clientId: 'fake-client' },
  tokens: { access_token: 'x', refresh_token: 'y', expires_at: Date.now() + 3600e3 },
}));
await c.close();
c = await connect();
assert.deepEqual(await names(c), ['ns_runCustomSuiteQL', 'netsuite_authenticate', 'netsuite_logout']);
await c.close();

console.log('smoke ok');
process.exit(0);
