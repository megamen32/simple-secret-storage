import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import test from 'node:test';

async function reservePort() {
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  return port;
}

async function waitUntilReady(origin, child) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (child.exitCode !== null) throw new Error(`SSS exited with ${child.exitCode}`);
    try {
      if ((await fetch(`${origin}/.well-known/oauth-authorization-server`)).ok) return;
    } catch {
      // The listener may not be ready yet.
    }
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error('SSS did not become ready');
}

async function stop(child) {
  if (child.exitCode !== null) return;
  await new Promise(resolve => {
    child.once('exit', resolve);
    child.kill('SIGTERM');
  });
}

test('OAuth clients and used authorization codes survive a service restart', async t => {
  const home = mkdtempSync(join(tmpdir(), 'sss-oauth-durable-'));
  const port = await reservePort();
  const origin = `http://127.0.0.1:${port}`;
  const env = { ...process.env, HOME: home, SSS_API_KEY: 'oauth-durable-test-key', SSS_PORT: String(port), SSS_SERVER_URL: origin };
  let child = spawn(process.execPath, ['dist/server.js'], { cwd: new URL('..', import.meta.url), env, stdio: 'ignore' });
  t.after(() => stop(child));
  await waitUntilReady(origin, child);

  const registered = await fetch(`${origin}/oauth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'durable-test', redirect_uris: ['http://127.0.0.1:32657/callback'] }),
  });
  assert.equal(registered.status, 201);
  const client = await registered.json();
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: client.client_id,
    redirect_uri: 'http://127.0.0.1:32657/callback',
    code_challenge: 'durable-challenge',
    code_challenge_method: 'S256',
    state: 'durable-state',
  });

  await stop(child);
  child = spawn(process.execPath, ['dist/server.js'], { cwd: new URL('..', import.meta.url), env, stdio: 'ignore' });
  await waitUntilReady(origin, child);
  const authorized = await fetch(`${origin}/oauth/authorize?${query}`, {
    headers: { 'x-sss-trusted-proxy': '1', 'x-gptadmin-user': 'roomhacker' },
    redirect: 'manual',
  });
  assert.equal(authorized.status, 302);
  const code = new URL(authorized.headers.get('location')).searchParams.get('code');
  assert.ok(code);

  const verifier = 'durable-verifier';
  const token = await fetch(`${origin}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant_type: 'authorization_code', client_id: client.client_id, code, redirect_uri: 'http://127.0.0.1:32657/callback', code_verifier: verifier }),
  });
  assert.equal(token.status, 400);
  // The test challenge is intentionally not the verifier hash. The code is still
  // checked for single-use after a valid exchange below using a matching pair.
  const validVerifier = 'durable-verifier-valid';
  const validChallenge = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(validVerifier))).toString('base64url');
  const secondQuery = new URLSearchParams({ ...Object.fromEntries(query), code_challenge: validChallenge, state: 'durable-state-2' });
  const secondAuthorized = await fetch(`${origin}/oauth/authorize?${secondQuery}`, { headers: { 'x-sss-trusted-proxy': '1', 'x-gptadmin-user': 'roomhacker' }, redirect: 'manual' });
  const secondCode = new URL(secondAuthorized.headers.get('location')).searchParams.get('code');
  const exchanged = await fetch(`${origin}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ grant_type: 'authorization_code', client_id: client.client_id, code: secondCode, redirect_uri: 'http://127.0.0.1:32657/callback', code_verifier: validVerifier }) });
  assert.equal(exchanged.status, 200);

  await stop(child);
  child = spawn(process.execPath, ['dist/server.js'], { cwd: new URL('..', import.meta.url), env, stdio: 'ignore' });
  await waitUntilReady(origin, child);
  const replay = await fetch(`${origin}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ grant_type: 'authorization_code', client_id: client.client_id, code: secondCode, redirect_uri: 'http://127.0.0.1:32657/callback', code_verifier: validVerifier }) });
  assert.equal(replay.status, 400);
});
