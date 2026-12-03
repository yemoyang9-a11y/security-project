const token = 'lab-alice';
const identityResponse = await fetch('/api/me', { headers: { 'x-lab-token': token }, redirect: 'error' });
const identity = { status: identityResponse.status, body: await identityResponse.json() };
const accountResponse = await fetch(`/api/accounts/${identity.body.accountId}`, {
  headers: { 'x-lab-token': token }, redirect: 'error'
});
const account = { status: accountResponse.status, body: await accountResponse.json() };
document.querySelector('#status').textContent = JSON.stringify({ identity, account }, null, 2);

document.querySelector('#own-order').addEventListener('click', async () => {
  const response = await fetch('/api/orders', {
    method: 'POST',
    headers: { 'x-lab-token': token, 'content-type': 'application/json' },
    body: JSON.stringify({ accountId: identity.body.accountId, symbol: 'LAB', quantity: 1 }),
    redirect: 'error'
  });
  const result = { status: response.status, body: await response.json() };
  document.querySelector('#result').textContent = JSON.stringify(result, null, 2);
});
