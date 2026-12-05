import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createHarness, tempDir } from './harness.ts';

function config(dataPath: string): Record<string, unknown> {
  return {
    enabled: true,
    dataPath,
    protectedGlobs: [],
    denyGlobs: [],
    allowGlobs: [],
    dangerousPatterns: [],
    blockReads: false,
    promptAlerts: true,
    order: 640,
  };
}

test('apply registers commands, tool, guard and prompt section', async () => {
  const harness = createHarness();
  await harness.apply(config(tempDir('wsg-plugin-')));

  assert.deepEqual(
    harness.commands.map((command) => command.name).sort(),
    ['guard', 'guard-check', 'guard-log'],
  );
  assert.equal(harness.tools.length, 1);
  assert.equal(harness.tools[0]?.name, 'workspace_guard_check');
  assert.equal(harness.guards.length, 1);
  assert.equal(harness.sections[0]?.name, 'workspace-guard');
});

test('guard blocks a write to .env and records a violation', async () => {
  const harness = createHarness();
  const dataPath = tempDir('wsg-plugin-');
  await harness.apply(config(dataPath));

  const reason = harness.guard()({ name: 'write', arguments: { path: '.env', content: 'X=1' } });
  assert.ok(reason);
  assert.match(reason, /workspace-guard/);
  assert.match(reason, /\.env/);

  const reply = await harness.command('guard-log').handler({ rawInput: '5' });
  assert.equal(reply.kind, 'success');
  assert.match(reply.text, /write/);
  assert.match(reply.text, /\.env/);
});

test('guard blocks dangerous shell commands', async () => {
  const harness = createHarness();
  await harness.apply(config(tempDir('wsg-plugin-')));

  const reason = harness.guard()({ name: 'shell_command', arguments: { command: 'rm -rf /' } });
  assert.ok(reason);
  assert.match(reason, /危险/);
});

test('guard allows ordinary files and read-only appends', async () => {
  const harness = createHarness();
  await harness.apply(config(tempDir('wsg-plugin-')));

  assert.equal(harness.guard()({ name: 'write', arguments: { path: 'src/index.ts' } }), undefined);
  assert.equal(harness.guard()({ name: 'read_file', arguments: { path: '.env' } }), undefined);
});

test('/guard-check previews a denial without executing', async () => {
  const harness = createHarness();
  await harness.apply(config(tempDir('wsg-plugin-')));

  const blocked = await harness.command('guard-check').handler({ rawInput: 'cmd:rm -rf /' });
  assert.equal(blocked.kind, 'error');
  assert.match(blocked.text, /拦截/);

  const allowed = await harness.command('guard-check').handler({ rawInput: 'src/index.ts' });
  assert.equal(allowed.kind, 'success');
  assert.match(allowed.text, /放行/);
});

test('workspace_guard_check reports the decision for a path', async () => {
  const harness = createHarness();
  await harness.apply(config(tempDir('wsg-plugin-')));

  const text = await harness.tool('workspace_guard_check').execute({ target: '.ssh/id_rsa' });
  assert.match(text, /拦截/);
  assert.match(text, /protected-glob/);
});

test('prompt section stays quiet until a violation exists', async () => {
  const harness = createHarness();
  await harness.apply(config(tempDir('wsg-plugin-')));
  const section = harness.sections[0];
  assert.ok(section);
  assert.equal(section.text(), '');

  harness.guard()({ name: 'write', arguments: { path: '.env' } });
  assert.match(section.text(), /今天已拦截 1 次/);
});
