import assert from 'node:assert/strict';
import { test } from 'node:test';

import { isCommandTool, isMutatingTool, splitCommandTokens } from '../src/policy.ts';

test('isMutatingTool keeps plain read-only tools read-only', () => {
  assert.equal(isMutatingTool('read_file'), false);
  assert.equal(isMutatingTool('read_many_files'), false);
  assert.equal(isMutatingTool('grep'), false);
  assert.equal(isMutatingTool('glob'), false);
  assert.equal(isMutatingTool('write_file'), true);
  assert.equal(isMutatingTool('edit_file'), true);
  assert.equal(isMutatingTool('shell_command'), true);
  assert.equal(isCommandTool('read_file'), false);
  assert.equal(isCommandTool('bash'), true);
});

test('splitCommandTokens separates shell words and operators', () => {
  assert.deepEqual(splitCommandTokens('cat .env'), ['cat', '.env']);
  assert.deepEqual(splitCommandTokens('echo X=1 > .env'), ['echo', 'X', '1', '.env']);
  assert.deepEqual(splitCommandTokens('ls; rm -rf /tmp'), ['ls', 'rm', '-rf', '/tmp']);
  assert.ok(splitCommandTokens('node --env-file=.env server.js').includes('.env'));
  assert.ok(splitCommandTokens('cat ".env"').includes('.env'));
  assert.deepEqual(splitCommandTokens('git commit -m "document .env parsing"'), [
    'git',
    'commit',
    '-m',
    'document .env parsing',
  ]);
});

test('splitCommandTokens tolerates empty and unterminated input', () => {
  assert.deepEqual(splitCommandTokens(''), []);
  assert.deepEqual(splitCommandTokens('   '), []);
  assert.deepEqual(splitCommandTokens('cat ".env'), ['cat', '.env']);
});
