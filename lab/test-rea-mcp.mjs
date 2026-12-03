import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const client = new Client({ name: 'rea-lab-verifier', version: '0.1.0' });
const command = process.platform === 'win32' ? (process.env.ComSpec || 'cmd.exe') : 'npx';
const args = process.platform === 'win32'
  ? ['/d', '/s', '/c', 'npx -y rea-agents@6.8.0 mcp']
  : ['-y', 'rea-agents@6.8.0', 'mcp'];
const transport = new StdioClientTransport({ command, args });
await client.connect(transport);
try {
  const listed = await client.listTools();
  assert(listed.tools.some(tool => tool.name === 'analyze_javascript_application'));
  const inputPath = fileURLToPath(new URL('rea-input/', import.meta.url));
  const response = await client.callTool({
    name: 'analyze_javascript_application',
    arguments: { input_path: inputPath, detail: 'summary' }
  });
  assert.equal(response.isError, undefined, JSON.stringify(response.content).slice(0, 1000));
  const evidenceId = response.structuredContent?.normalized_result?.parent_evidence_id;
  assert.match(evidenceId, /^ev_/);
  const factsResponse = await client.callTool({
    name: 'inspect_analysis_view',
    arguments: {
      source: { kind: 'retained-evidence', evidence_id: evidenceId },
      view: {
        kind: 'javascript-facts',
        where: { kinds: ['endpoint'] },
        property_keys: ['value', 'resolution'],
        limit: 20
      }
    }
  });
  assert.equal(factsResponse.isError, undefined, JSON.stringify(factsResponse.content).slice(0, 1000));
  const facts = factsResponse.structuredContent?.normalized_result;
  const values = facts?.rows?.map(row => row.properties?.value) ?? [];
  console.log(JSON.stringify({ passed: true, toolCount: listed.tools.length, evidenceId, endpointValues: values }));
} finally {
  await client.close();
}
