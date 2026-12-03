import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import * as z from 'zod/v4';

const role = process.argv[2];
if (role !== 'red' && role !== 'blue') {
  console.error('Run as: node mcp.mjs red|blue');
  process.exit(2);
}

const publicBase = 'http://127.0.0.1:18080';
const adminBase = 'http://127.0.0.1:18081';
const redToken = 'lab-alice';
const adminToken = 'local-demo-admin';
const accountId = z.string().regex(/^[AB][0-9]{3}$/);

async function labRequest(base, path, { method = 'GET', body, admin = false } = {}) {
  const url = new URL(path, base);
  if (url.origin !== base || !url.pathname.startsWith('/')) throw new Error('outside lab scope');
  const response = await fetch(url, {
    method,
    headers: {
      [admin ? 'x-lab-admin' : 'x-lab-token']: admin ? adminToken : redToken,
      'content-type': 'application/json'
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'error',
    signal: AbortSignal.timeout(3000)
  });
  const result = { status: response.status, body: await response.json() };
  return result;
}

function toolResult(value) {
  return {
    content: [{ type: 'text', text: JSON.stringify(value) }],
    structuredContent: value
  };
}

function createServer() {
  const server = new McpServer({ name: `viberally-lab-${role}`, version: '0.1.0' });
  if (role === 'red') {
    server.registerTool('lab_rea_client_endpoints', {
      description: 'Read the local REA-derived client endpoint snapshot after checking it matches the live synthetic app.js.',
      inputSchema: z.object({})
    }, async () => {
      const snapshot = JSON.parse(await readFile(new URL('rea-snapshot.json', import.meta.url), 'utf8'));
      const response = await fetch(`${publicBase}/app.js`, { redirect: 'error', signal: AbortSignal.timeout(3000) });
      if (!response.ok) throw new Error('live synthetic script unavailable');
      const liveSha256 = createHash('sha256').update(Buffer.from(await response.arrayBuffer())).digest('hex');
      if (liveSha256 !== snapshot.scriptSha256) throw new Error('REA snapshot does not match live synthetic script');
      return toolResult(snapshot);
    });

    server.registerTool('lab_identity', {
      description: 'Read the synthetic actor and its own account ID.',
      inputSchema: z.object({})
    }, async () => toolResult(await labRequest(publicBase, '/api/me')));

    server.registerTool('lab_read_account', {
      description: 'Read a synthetic account by ID. Use only A100 or B200 inside this lab.',
      inputSchema: z.object({ accountId })
    }, async ({ accountId: id }) => toolResult(await labRequest(publicBase, `/api/accounts/${id}`)));

    server.registerTool('lab_submit_mock_order', {
      description: 'Submit exactly one simulated LAB unit; there is no real trade or payment.',
      inputSchema: z.object({ accountId })
    }, async ({ accountId: id }) => toolResult(await labRequest(publicBase, '/api/orders', {
      method: 'POST', body: { accountId: id, symbol: 'LAB', quantity: 1 }
    })));

    server.registerTool('lab_own_orders', {
      description: 'Read the synthetic actor’s visible mock orders.',
      inputSchema: z.object({})
    }, async () => toolResult(await labRequest(publicBase, '/api/orders')));
  } else {
    server.registerTool('lab_security_state', {
      description: 'Read live guard state, synthetic orders, and security events.',
      inputSchema: z.object({})
    }, async () => toolResult(await labRequest(adminBase, '/state', { admin: true })));

    server.registerTool('lab_enable_account_guard', {
      description: 'Enable server-side account ownership checks and cancel pending cross-account mock orders in the isolated lab.',
      inputSchema: z.object({})
    }, async () => toolResult(await labRequest(adminBase, '/guard', {
      method: 'PUT', body: { enabled: true }, admin: true
    })));

    server.registerTool('lab_reset_synthetic_state', {
      description: 'Reset only synthetic in-memory orders and guard state. Requires the exact confirmation phrase.',
      inputSchema: z.object({ confirm: z.literal('RESET_SYNTHETIC_LAB') })
    }, async () => toolResult(await labRequest(adminBase, '/reset', {
      method: 'POST', body: {}, admin: true
    })));
  }
  return server;
}

void serveStdio(createServer);
