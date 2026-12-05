import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  DEFAULT_PROTECTED_GLOBS,
  checkCommand,
  checkPath,
  detectKind,
  extractStrings,
  globToRegExp,
  looksLikePath,
  matchGlob,
  normalizePath,
  type PathPolicy,
} from '../src/policy.ts';

const CWD = 'C:/work/project';

function policy(overrides: Partial<PathPolicy> = {}): PathPolicy {
  return {
    cwd: CWD,
    protectedGlobs: [...DEFAULT_PROTECTED_GLOBS],
    denyGlobs: [],
    allowGlobs: [],
    mutating: true,
    blockReads: false,
    ...overrides,
  };
}

test('globToRegExp: ** matches zero or more directories', () => {
  assert.match('C:/work/project/.env', globToRegExp('**/.env'));
  assert.match('C:/work/project/.env.local', globToRegExp('**/.env.*'));
  assert.doesNotMatch('C:/work/project/env.example', globToRegExp('**/.env'));
});

test('globToRegExp: * stays inside one segment', () => {
  assert.match('/a/b/key.pem', globToRegExp('**/*.pem'));
  assert.doesNotMatch('/a/b/key.pem.bak', globToRegExp('**/*.pem'));
});

test('matchGlob tolerates malformed patterns', () => {
  assert.equal(matchGlob('[', '/a'), false);
});

test('normalizePath resolves relative paths and keeps drive letters', () => {
  assert.equal(normalizePath('.env', CWD), 'C:/work/project/.env');
  assert.equal(normalizePath('..\\secrets\\id_rsa', CWD), 'C:/work/secrets/id_rsa');
  assert.equal(normalizePath('D:\\keys\\a.pem', CWD), 'D:/keys/a.pem');
  assert.equal(normalizePath('\'./.env\'', CWD), 'C:/work/project/.env');
});

test('checkPath denies protected files for mutating tools', () => {
  const decision = checkPath('.env', policy());
  assert.equal(decision.allow, false);
  assert.match(decision.rule, /^protected-glob:/);
});

test('checkPath allows protected files for read-only tools unless blockReads', () => {
  const read = checkPath('.ssh/id_rsa', policy({ mutating: false }));
  assert.equal(read.allow, true);
  const blocked = checkPath('.ssh/id_rsa', policy({ mutating: false, blockReads: true }));
  assert.equal(blocked.allow, false);
});

test('checkPath: deny glob beats allow glob', () => {
  const decision = checkPath(
    '.env',
    policy({ denyGlobs: ['**/.env'], allowGlobs: ['**/.env'] }),
  );
  assert.equal(decision.allow, false);
  assert.match(decision.rule, /^deny-glob:/);
});

test('checkPath: allow glob re-opens a protected file', () => {
  const decision = checkPath(
    '.env.example',
    policy({ allowGlobs: ['**/.env.example'] }),
  );
  assert.equal(decision.allow, true);
  assert.match(decision.rule, /^allow-glob:/);
});

test('checkPath: ordinary files are allowed', () => {
  const decision = checkPath('src/index.ts', policy());
  assert.equal(decision.allow, true);
  assert.equal(decision.rule, 'none');
});

test('checkCommand blocks destructive commands', () => {
  assert.equal(checkCommand('rm -rf /', ['rm\\s+-rf\\s+/']).allow, false);
  assert.equal(checkCommand('git push --force origin main', ['push\\s+--force']).allow, false);
  assert.equal(checkCommand('npm test', ['rm\\s+-rf\\s+/']).allow, true);
});

test('detectKind separates commands from paths', () => {
  assert.equal(detectKind('rm -rf ~'), 'command');
  assert.equal(detectKind('cmd:npm install'), 'command');
  assert.equal(detectKind('path:.env'), 'path');
  assert.equal(detectKind('src/index.ts'), 'path');
});

test('extractStrings walks nested argument trees', () => {
  const strings = extractStrings({ path: '.env', options: { files: ['a.ts', 'b.ts'] } });
  assert.deepEqual(strings, ['.env', 'a.ts', 'b.ts']);
});

test('looksLikePath skips prose but accepts filenames and paths', () => {
  assert.equal(looksLikePath('.env'), true);
  assert.equal(looksLikePath('C:\\Users\\me\\.ssh\\id_rsa'), true);
  assert.equal(looksLikePath('src/index.ts'), true);
  assert.equal(looksLikePath('the config looks fine'), false);
  assert.equal(looksLikePath(''), false);
});
