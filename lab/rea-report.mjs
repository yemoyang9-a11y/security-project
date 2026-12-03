import { readFileSync, writeFileSync } from 'node:fs';

const path = process.argv[2];
if (!path) {
  console.error('Usage: node rea-report.mjs <REA evidence bundle JSON>');
  process.exit(2);
}
const bundle = JSON.parse(readFileSync(path, 'utf8'));
const record = bundle.records?.find(item => item.operation === 'analyze_javascript_application');
if (!record) throw new Error('No JavaScript application Evidence record');
const result = record.normalized_result;
const endpoints = result.graph.nodes
  .filter(node => node.kind === 'endpoint')
  .flatMap(node => node.observations.map(item => ({
    value: item.properties.value,
    resolution: item.properties.resolution ?? 'exact',
    source: item.evidence.location?.value?.source ?? null,
    line: item.evidence.location?.value?.start?.line ?? null
  })));
const scriptSha256 = result.graph.nodes
  .filter(node => node.kind === 'endpoint')
  .flatMap(node => node.observations)
  .map(item => item.evidence.artifact?.sha256)
  .find(Boolean) ?? null;
const report = {
  evidenceId: record.evidence_id,
  artifactSha256: result.root_artifact_sha256,
  scriptSha256,
  endpoints,
  routeInventoryCount: result.route_inventory.routes.length,
  note: 'Static candidates; runtime reachability and authorization require separate tests.'
};
const output = JSON.stringify(report, null, 2) + '\n';
if (process.argv[3]) writeFileSync(process.argv[3], output, 'utf8');
else process.stdout.write(output);
