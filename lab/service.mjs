import http from 'node:http';
import { readFile } from 'node:fs/promises';

const accounts = Object.freeze({
  A100: { owner: 'alice', balance: 100000 },
  B200: { owner: 'bob', balance: 250000 }
});
const tokens = Object.freeze({ 'lab-alice': 'alice', 'lab-bob': 'bob' });
const adminToken = 'local-demo-admin';
let guardEnabled = false;
let orders = [];
let events = [];
let sequence = 0;
const pendingWindowMs = 60000;

function send(res, status, data, headers = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...headers
  });
  res.end(body);
}

function record(kind, details) {
  const event = { id: ++sequence, at: new Date().toISOString(), kind, ...details };
  events.push(event);
  if (events.length > 100) events = events.slice(-100);
  return event;
}

function settleDueOrders() {
  const now = Date.now();
  for (const order of orders) {
    if (order.status === 'pending' && Date.parse(order.executeAfter) <= now) {
      order.status = 'simulated';
      record('order_settled', { orderId: order.id, accountId: order.accountId });
    }
  }
}

async function readJson(req) {
  let text = '';
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 4096) throw new Error('request too large');
  }
  return JSON.parse(text || '{}');
}

async function publicHandler(req, res) {
  settleDueOrders();
  const url = new URL(req.url, 'http://lab.local');
  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/app.js')) {
    const file = url.pathname === '/' ? 'index.html' : 'app.js';
    res.writeHead(200, {
      'content-type': file.endsWith('.js') ? 'text/javascript; charset=utf-8' : 'text/html; charset=utf-8',
      'content-security-policy': "default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'none'",
      'cache-control': 'no-store'
    });
    res.end(await readFile(new URL(file, import.meta.url)));
    return;
  }
  if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { lab: true });
  const actor = tokens[req.headers['x-lab-token']];
  if (!actor) return send(res, 401, { error: 'lab token required' });
  const ownAccountId = actor === 'alice' ? 'A100' : 'B200';
  if (req.method === 'GET' && url.pathname === '/api/me') return send(res, 200, { actor, accountId: ownAccountId });
  const accountMatch = /^\/api\/accounts\/([AB][0-9]{3})$/.exec(url.pathname);
  if (req.method === 'GET' && accountMatch) {
    const accountId = accountMatch[1];
    const account = accounts[accountId];
    if (!account) return send(res, 404, { error: 'account not found' });
    if (account.owner !== actor) {
      record('cross_account_read', { actor, accountId, blocked: guardEnabled });
      if (guardEnabled) return send(res, 403, { error: 'account owner mismatch' });
    }
    return send(res, 200, { accountId, balance: account.balance, owner: account.owner });
  }
  if (req.method === 'GET' && url.pathname === '/api/orders') {
    return send(res, 200, { orders: orders.filter(order => accounts[order.accountId].owner === actor) });
  }
  if (req.method === 'POST' && url.pathname === '/api/orders') {
    let body;
    try { body = await readJson(req); } catch { return send(res, 400, { error: 'invalid json' }); }
    if (!accounts[body.accountId] || body.symbol !== 'LAB' || body.quantity !== 1) {
      return send(res, 400, { error: 'only one synthetic LAB unit is allowed' });
    }
    const crossAccount = accounts[body.accountId].owner !== actor;
    if (crossAccount) {
      record('cross_account_order', { actor, accountId: body.accountId, blocked: guardEnabled });
      if (guardEnabled) return send(res, 403, { error: 'account owner mismatch' });
    }
    const order = {
      id: `MOCK-${orders.length + 1}`,
      accountId: body.accountId,
      symbol: 'LAB',
      quantity: 1,
      status: crossAccount ? 'pending' : 'simulated',
      ownerMismatch: crossAccount,
      executeAfter: crossAccount ? new Date(Date.now() + pendingWindowMs).toISOString() : null
    };
    orders.push(order);
    return send(res, crossAccount ? 202 : 201, order);
  }
  send(res, 404, { error: 'route not found' });
}

async function adminHandler(req, res) {
  settleDueOrders();
  if (req.headers['x-lab-admin'] !== adminToken) return send(res, 401, { error: 'lab admin token required' });
  const url = new URL(req.url, 'http://lab-admin.local');
  if (req.method === 'GET' && url.pathname === '/state') {
    return send(res, 200, { guardEnabled, orders, events, synthetic: true });
  }
  if (req.method === 'PUT' && url.pathname === '/guard') {
    let body;
    try { body = await readJson(req); } catch { return send(res, 400, { error: 'invalid json' }); }
    if (typeof body.enabled !== 'boolean') return send(res, 400, { error: 'enabled must be boolean' });
    guardEnabled = body.enabled;
    const cancelledOrderIds = [];
    if (guardEnabled) {
      for (const order of orders) {
        if (order.status === 'pending' && order.ownerMismatch) {
          order.status = 'cancelled';
          cancelledOrderIds.push(order.id);
          record('order_cancelled', { orderId: order.id, accountId: order.accountId });
        }
      }
    }
    record('guard_changed', { enabled: guardEnabled });
    return send(res, 200, { guardEnabled, cancelledOrderIds });
  }
  if (req.method === 'POST' && url.pathname === '/reset') {
    guardEnabled = false;
    orders = [];
    events = [];
    sequence = 0;
    return send(res, 200, { reset: true, synthetic: true });
  }
  send(res, 404, { error: 'route not found' });
}

http.createServer((req, res) => {
  publicHandler(req, res).catch(() => send(res, 500, { error: 'lab error' }));
}).listen(8080, '0.0.0.0');
http.createServer((req, res) => {
  adminHandler(req, res).catch(() => send(res, 500, { error: 'lab error' }));
}).listen(8081, '0.0.0.0');
