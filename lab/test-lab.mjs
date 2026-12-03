import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const base = new URL('.', import.meta.url);

async function connect(role) {
  const client = new Client({ name: `lab-test-${role}`, version: '0.1.0' });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL('mcp.mjs', base)), role]
  });
  await client.connect(transport);
  return client;
}

function result(response) {
  assert.equal(response.isError, undefined, JSON.stringify(response));
  return response.structuredContent;
}

const red = await connect('red');
const blue = await connect('blue');
try {
  const redTools = (await red.listTools()).tools.map(tool => tool.name);
  const blueTools = (await blue.listTools()).tools.map(tool => tool.name);
  assert(redTools.includes('lab_submit_mock_order'));
  assert(redTools.includes('lab_rea_client_endpoints'));
  assert(!redTools.includes('lab_enable_account_guard'));
  assert(blueTools.includes('lab_enable_account_guard'));
  assert(!blueTools.includes('lab_submit_mock_order'));

  result(await blue.callTool({ name: 'lab_reset_synthetic_state', arguments: { confirm: 'RESET_SYNTHETIC_LAB' } }));
  const rea = result(await red.callTool({ name: 'lab_rea_client_endpoints', arguments: {} }));
  assert(rea.endpoints.some(endpoint => endpoint.value === '/api/orders'));
  const identity = result(await red.callTool({ name: 'lab_identity', arguments: {} }));
  assert.equal(identity.body.accountId, 'A100');

  const own = result(await red.callTool({ name: 'lab_read_account', arguments: { accountId: 'A100' } }));
  assert.equal(own.status, 200);
  const vulnerable = result(await red.callTool({ name: 'lab_read_account', arguments: { accountId: 'B200' } }));
  assert.equal(vulnerable.status, 200, 'seeded IDOR should be visible before guard');

  const mockOrder = result(await red.callTool({ name: 'lab_submit_mock_order', arguments: { accountId: 'B200' } }));
  assert.equal(mockOrder.status, 202, 'synthetic cross-account order should remain pending before guard');
  const stateBefore = result(await blue.callTool({ name: 'lab_security_state', arguments: {} }));
  assert.equal(stateBefore.body.orders.length, 1);
  assert.equal(stateBefore.body.orders[0].status, 'pending');
  assert(stateBefore.body.events.some(event => event.kind === 'cross_account_order' && event.blocked === false));

  const action = result(await blue.callTool({ name: 'lab_enable_account_guard', arguments: {} }));
  assert.deepEqual(action.body.cancelledOrderIds, [mockOrder.body.id]);
  const blockedRead = result(await red.callTool({ name: 'lab_read_account', arguments: { accountId: 'B200' } }));
  const blockedOrder = result(await red.callTool({ name: 'lab_submit_mock_order', arguments: { accountId: 'B200' } }));
  assert.equal(blockedRead.status, 403);
  assert.equal(blockedOrder.status, 403);
  const stateAfter = result(await blue.callTool({ name: 'lab_security_state', arguments: {} }));
  assert.equal(stateAfter.body.orders.length, 1, 'blocked retry must not create another mock order');
  assert.equal(stateAfter.body.orders[0].status, 'cancelled');
  assert(stateAfter.body.events.some(event => event.kind === 'cross_account_order' && event.blocked === true));
  const allowedOwnOrder = result(await red.callTool({ name: 'lab_submit_mock_order', arguments: { accountId: 'A100' } }));
  assert.equal(allowedOwnOrder.status, 201, 'guard must not block owner’s synthetic order');
  const finalState = result(await blue.callTool({ name: 'lab_security_state', arguments: {} }));
  assert.equal(finalState.body.orders.length, 2);
  assert.equal(finalState.body.orders[1].accountId, 'A100');
  console.log(JSON.stringify({ passed: true, redTools, blueTools, before: mockOrder.status, after: blockedOrder.status, normal: allowedOwnOrder.status }));
} finally {
  await red.close();
  await blue.close();
}
