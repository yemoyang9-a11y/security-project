import http from 'node:http';

function createGateway(port) {
  return http.createServer((incoming, outgoing) => {
    const upstream = http.request({
      hostname: 'brokerage-lab',
      port,
      path: incoming.url,
      method: incoming.method,
      headers: { ...incoming.headers, host: 'brokerage-lab' },
      timeout: 3000
    }, response => {
      outgoing.writeHead(response.statusCode, response.headers);
      response.pipe(outgoing);
    });
    upstream.on('timeout', () => upstream.destroy(new Error('upstream timeout')));
    upstream.on('error', () => {
      if (!outgoing.headersSent) outgoing.writeHead(502);
      outgoing.end();
    });
    incoming.pipe(upstream);
  }).listen(port, '0.0.0.0');
}

createGateway(8080);
createGateway(8081);
