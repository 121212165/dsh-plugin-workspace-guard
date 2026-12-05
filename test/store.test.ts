import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { ViolationLog } from '../src/store.ts';
import { tempDir } from './harness.ts';

const entry = (target: string) => ({
  ts: new Date().toISOString(),
  tool: 'write',
  kind: 'path' as const,
  rule: 'protected-glob:**/.env',
  target,
  reason: 'protected',
});

test('ViolationLog appends JSONL and tails entries', () => {
  const dir = tempDir('wsg-store-');
  const log = new ViolationLog(dir);
  log.append(entry('.env'));
  log.append(entry('id_rsa'));
  const tail = log.tail(1);
  assert.equal(tail.length, 1);
  assert.equal(tail[0]?.target, 'id_rsa');
  assert.equal(readFileSync(log.file, 'utf8').trim().split('\n').length, 2);
});

test('ViolationLog skips corrupt lines', () => {
  const dir = tempDir('wsg-store-');
  const log = new ViolationLog(dir);
  log.append(entry('.env'));
  appendFileSync(log.file, 'not-json\n', 'utf8');
  log.append(entry('.aws/credentials'));
  const all = log.tail(10);
  assert.equal(all.length, 2);
  assert.equal(all[1]?.target, '.aws/credentials');
});

test('ViolationLog reads entries written by another instance', () => {
  const dir = tempDir('wsg-store-');
  const first = new ViolationLog(dir);
  first.append(entry('.env'));
  const second = new ViolationLog(join(dir, '.'));
  assert.equal(second.tail(5).length, 1);
  assert.equal(second.countOn(), 1);
});
