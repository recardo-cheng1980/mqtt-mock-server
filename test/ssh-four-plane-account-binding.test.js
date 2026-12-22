'use strict';

// Run: node --test test/ssh-four-plane-account-binding.test.js
// Paired plan: develop_v2_0/docs/ssh-four-plane-account-binding-plan-20261221.md
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { resolveAccountBoundPlaneUserSignRequest: resolve, resolvePlaneUserSignRequest: legacy } = require('../ssh-plane-policy');

test('four-plane binding derives exact account principals and preserves legacy routes', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-account-binding-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const pairs = [['host','host-admin'],['host','auditor'],['dmzns','host-admin'],
    ['dmzns','auditor'],['dmzns','ot-admin'],['dmzns','ot-operator'],['dmzns','dmz-admin'],
    ['otns','ot-admin'],['otns','ot-operator'],['itns','it-admin']];
  const env = {};
  for (const [plane, role] of pairs) {
    env[`VAULT_SSH_USER_MOUNT_${plane.toUpperCase()}`] = `ssh_user_${plane}`;
    const suffix = role.toUpperCase().replaceAll('-', '_');
    env[`VAULT_SSH_USER_ROLE_${suffix}`] = `${role}-login`;
    const filename = path.join(dir, suffix);
    fs.writeFileSync(filename, `fixture-${suffix}`, { mode: 0o600 });
    env[`VAULT_SSH_USER_TOKEN_${suffix}_FILE`] = filename;
  }
  const body = { public_key: 'ssh-ed25519 '+Buffer.alloc(32, 1).toString('base64'),
    device_id: 'kms-3756070959', engineer_id: 'operator02', login_account: 'operator02' };
  for (const [plane, role] of pairs) {
    const request = { ...body, role };
    const result = resolve(plane, request, env);
    assert.equal(result.principal, `${role}:operator02@kms-3756070959`);
    assert.equal(result.loginAccount, 'operator02');
    assert.equal(result.vaultMount, `ssh_user_${plane}`);
    assert.equal(result.vaultRole, `${role}-login`);
    assert.deepEqual(result.extensions, { 'permit-pty': '' });
    const next = resolve(plane, { ...request, engineer_id: 'operator03', login_account: 'operator03' }, env);
    assert.notEqual(next.principal, result.principal);
    const old = { ...request }; delete old.login_account;
    assert.equal(legacy(plane, old, env).principal, `${role}@kms-3756070959`);
    assert.throws(() => resolve(plane, old, env), e => e.statusCode === 400);
  }
  for (const login_account of ['', 'Root', 'a@kms-1', 'a:b', 'a,b', '../user', 'a\n', 'a'.repeat(33), ['operator02']]) {
    assert.throws(() => resolve('host', { ...body, role: 'host-admin', login_account }, env), e => e.statusCode === 400);
  }
  assert.throws(() => resolve('host', { ...body, role: 'host-admin', engineer_id: 'other' }, env), e => e.statusCode === 400);
  assert.throws(() => resolve('host', { ...body, role: 'host-admin', engineer_id: 'operator02\n', login_account: 'operator02\n' }, env), e => e.statusCode === 400);
  assert.throws(() => resolve('host', { ...body, role: 'host-admin', device_id: 'kms-123\n' }, env), e => e.statusCode === 400);
  assert.throws(() => resolve('host', { ...body, role: ['host-admin'] }, env), e => e.statusCode === 400);
  assert.throws(() => resolve('itns', { ...body, role: 'host-admin' }, env), e => e.statusCode === 400);
  assert.throws(() => resolve('host', { ...body, role: 'toString' }, env), e => e.statusCode === 400);
  assert.throws(() => resolve('unknown', { ...body, role: 'host-admin' }, env), e => e.statusCode === 400);
  assert.throws(() => resolve('host', { ...body, role: 'host-admin', device_id: 'kms-'+'1'.repeat(21) }, env), e => e.statusCode === 400);
  for (const field of ['principal', 'target', 'ttl', 'vault_role', 'vault_mount', 'extensions']) {
    assert.throws(() => resolve('host', { ...body, role: 'host-admin', [field]: 'caller' }, env), e => e.statusCode === 400);
  }
  assert.throws(() => resolve('host', [], env), e => e.statusCode === 400);
  assert.throws(() => legacy('dmzns', { ...body, role: 'host-admin' }, env), e => e.statusCode === 400);
  assert.equal(legacy('host', { ...body, role: 'host-admin' }, env).principal, 'host-admin:operator02@kms-3756070959');
});
