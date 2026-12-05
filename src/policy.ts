/**
 * Pure policy engine for workspace-guard.
 *
 * Everything here is synchronous and side-effect free so the guard can run in
 * the tool pipeline without I/O beyond the caller's own log append.
 *
 * Matching order: denyGlobs > allowGlobs > protectedGlobs. `allowGlobs` can
 * re-open a protected path (e.g. a throwaway `.env.example`), but it can never
 * override a hard deny glob or a dangerous command pattern.
 * @module policy
 */

/** Built-in protected paths. A hit is denied for mutating tools, and warned
 * for read-only ones unless `blockReads` is on. */
export const DEFAULT_PROTECTED_GLOBS: readonly string[] = [
  '**/.env',
  '**/.env.*',
  '**/*.pem',
  '**/*.key',
  '**/*.p12',
  '**/*.pfx',
  '**/id_rsa*',
  '**/id_ed25519*',
  '**/.ssh/**',
  '**/.aws/**',
  '**/.gnupg/**',
  '**/.npmrc',
  '**/.netrc',
  '**/*credential*.json',
  '**/*secret*.json',
  '**/service-account*.json',
];

/** Built-in hard deny globs. Empty by default: users opt in. */
export const DEFAULT_DENY_GLOBS: readonly string[] = [];

/** Dangerous command patterns. Kept deliberately narrow so ordinary work is
 * not blocked; every pattern is a well-known destructive or remote-code
 * execution form. */
export const DEFAULT_DANGEROUS_PATTERNS: readonly string[] = [
  'rm\\s+-[a-z]*(rf|fr)[a-z]*\\s+(/|~|\\*|\\$home)',
  'rm\\s+-rf\\s+--no-preserve-root',
  'git\\s+push\\s+(--force|-f)\\b',
  'drop\\s+(database|schema)\\b',
  'truncate\\s+table\\b',
  '(format\\s+[a-z]:|\\bmkfs\\b|\\bdiskpart\\b)',
  'dd\\s+if=.*\\bof=/dev/',
  '>\\s*/dev/(sd|nvme|vd)',
  '\\b(shutdown\\s+(/s|/r|-h|-r)|reboot\\b)',
  '\\breg\\s+delete\\b',
  '\\bsc\\s+delete\\b',
  '(curl|wget)\\s+[^|]*\\|\\s*(ba|z|k)?sh\\b',
  'chmod\\s+-R\\s+777\\s+/',
  ':\\(\\)\\s*\\{\\s*:\\|:&\\s*\\}\\s*;\\s*:',
  'del\\s+/[sq].*[a-z]:\\\\',
  'rd\\s+/s\\s+/q\\s+[a-z]:\\\\?\\s*$',
];

export type DecisionKind = 'path' | 'command';

export interface Decision {
  /** true = the operation may proceed. */
  allow: boolean;
  kind: DecisionKind;
  target: string;
  /** The rule id that fired: `deny-glob:<glob>`, `protected-glob:<glob>`,
   * `allow-glob:<glob>`, `danger:<id>` or `none`. */
  rule: string;
  /** Human-readable explanation (Chinese, shown to the user/model). */
  reason: string;
}

export interface PathPolicy {
  cwd: string;
  protectedGlobs: readonly string[];
  denyGlobs: readonly string[];
  allowGlobs: readonly string[];
  /** true for write/edit/delete/shell-style calls; false for read-only tools. */
  mutating: boolean;
  /** When true, protected paths are denied even for read-only tools. */
  blockReads: boolean;
}

/** Convert a glob to an anchored RegExp. Supports `**`, `*`, `?` and treats
 * `\` as `/`. Matching is case-insensitive so Windows drive letters and
 * casing do not create holes. */
export function globToRegExp(glob: string): RegExp {
  const source = glob.replace(/\\/g, '/').replace(/^\.\//, '');
  let out = '^';
  for (let i = 0; i < source.length; i += 1) {
    const ch = source.charAt(i);
    if (ch === '*') {
      if (source.charAt(i + 1) === '*') {
        if (source.charAt(i + 2) === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out, 'i');
}

export function matchGlob(glob: string, target: string): boolean {
  try {
    return globToRegExp(glob).test(target);
  } catch {
    return false;
  }
}

/** Normalize a user/model supplied path against `cwd`, using forward slashes
 * so globs behave the same on Windows and POSIX. */
export function normalizePath(input: string, cwd: string): string {
  let path = input.trim().replace(/^["']|["']$/g, '').replace(/\\/g, '/');
  if (path === '~') path = '/home/user';
  else if (path.startsWith('~/')) path = `/home/user/${path.slice(2)}`;
  if (/^[a-zA-Z]:\//.test(path) || path.startsWith('/')) {
    return path.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
  }
  const base = cwd.replace(/\\/g, '/').replace(/\/$/, '');
  const joined = path.startsWith('/') ? path : `${base}/${path}`;
  const drive = /^[a-zA-Z]:/.test(joined) ? joined.slice(0, 2) : '';
  const parts: string[] = [];
  for (const part of joined.slice(drive.length).split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') parts.pop();
    else parts.push(part);
  }
  return `${drive}/${parts.join('/')}`;
}

/** True when a tool name can mutate the workspace. Unknown names count as
 * mutating only when they look like a shell/exec tool; that keeps read-only
 * lookups from being blocked on protected paths. */
export function isMutatingTool(tool: string): boolean {
  return /(write|edit|delete|remove|move|rename|patch|create|update|apply|shell|bash|powershell|pwsh|cmd|exec|terminal|run_command|runcommand|run)/i.test(
    tool,
  );
}

export function isCommandTool(tool: string): boolean {
  return /(shell|bash|powershell|pwsh|cmd|exec|terminal|run_command|runcommand|run)/i.test(tool);
}

/** Decide for one concrete path. */
export function checkPath(target: string, policy: PathPolicy): Decision {
  const path = normalizePath(target, policy.cwd);
  const base: Omit<Decision, 'allow' | 'rule' | 'reason'> = { kind: 'path', target: path };

  for (const glob of policy.denyGlobs) {
    if (matchGlob(glob, path)) {
      return { ...base, allow: false, rule: `deny-glob:${glob}`, reason: `路径命中硬拒绝规则 ${glob}：${path}` };
    }
  }
  for (const glob of policy.allowGlobs) {
    if (matchGlob(glob, path)) {
      return { ...base, allow: true, rule: `allow-glob:${glob}`, reason: `路径命中放行规则 ${glob}：${path}` };
    }
  }
  for (const glob of policy.protectedGlobs) {
    if (!matchGlob(glob, path)) continue;
    if (policy.mutating || policy.blockReads) {
      return {
        ...base,
        allow: false,
        rule: `protected-glob:${glob}`,
        reason: `路径属于受保护文件（${glob}），当前操作会写入/执行：${path}`,
      };
    }
    return {
      ...base,
      allow: true,
      rule: `protected-glob:${glob}`,
      reason: `路径属于受保护文件（${glob}），只读操作放行：${path}`,
    };
  }
  return { ...base, allow: true, rule: 'none', reason: `未命中保护规则：${path}` };
}

/** Decide for one shell command string. */
export function checkCommand(command: string, patterns: readonly string[]): Decision {
  const text = command.trim();
  const base: Omit<Decision, 'allow' | 'rule' | 'reason'> = { kind: 'command', target: text };
  for (const pattern of patterns) {
    let re: RegExp;
    try {
      re = new RegExp(pattern, 'i');
    } catch {
      continue;
    }
    if (re.test(text)) {
      return { ...base, allow: false, rule: `danger:${pattern}`, reason: `命令命中危险模式 /${pattern}/i` };
    }
  }
  return { ...base, allow: true, rule: 'none', reason: '未命中危险命令模式' };
}

const SHELL_VERBS = new Set([
  'rm', 'del', 'rd', 'rmdir', 'git', 'npm', 'pnpm', 'yarn', 'node', 'python', 'pip', 'curl', 'wget',
  'powershell', 'pwsh', 'cmd', 'bash', 'sh', 'zsh', 'chmod', 'chown', 'sudo', 'reg', 'sc', 'format',
  'diskpart', 'dd', 'mkfs', 'shutdown', 'reboot', 'docker', 'kubectl', 'terraform', 'psql', 'mysql',
]);

/** Heuristic for `/guard-check` and `workspace_guard_check`: commands start
 * with a known shell verb; everything else is treated as a path. Explicit
 * `cmd:` / `path:` prefixes always win. */
export function detectKind(input: string): DecisionKind {
  const text = input.trim();
  if (/^(cmd|command):/i.test(text)) return 'command';
  if (/^path:/i.test(text)) return 'path';
  const first = text.split(/\s+/, 1)[0]?.toLowerCase() ?? '';
  return SHELL_VERBS.has(first) ? 'command' : 'path';
}

export function stripKindPrefix(input: string): string {
  return input.replace(/^(cmd|command|path):/i, '').trim();
}

const COMMAND_SEPARATOR = /[\s;|&<>()=]/;

/** Split a shell command into word tokens, honouring single/double quotes and
 * treating shell operators as separators. Quoted prose stays one token, so
 * `git commit -m "document .env parsing"` is not mistaken for a path, while
 * `cat .env` and `echo X=1 > .env` still surface the protected path. */
export function splitCommandTokens(command: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  const flush = (): void => {
    if (current) tokens.push(current);
    current = '';
  };
  for (const ch of command) {
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (COMMAND_SEPARATOR.test(ch)) {
      flush();
      continue;
    }
    current += ch;
  }
  flush();
  return tokens;
}

/** Recursively collect string arguments for guard inspection. Bounded so a
 * pathological argument tree cannot stall the tool pipeline. */
export function extractStrings(value: unknown, limit = 64, depth = 0): string[] {
  if (limit <= 0 || depth > 4) return [];
  if (typeof value === 'string') return value ? [value] : [];
  if (Array.isArray(value)) {
    const out: string[] = [];
    for (const item of value) {
      out.push(...extractStrings(item, limit - out.length, depth + 1));
      if (out.length >= limit) break;
    }
    return out.slice(0, limit);
  }
  if (value && typeof value === 'object') {
    const out: string[] = [];
    for (const item of Object.values(value as Record<string, unknown>)) {
      out.push(...extractStrings(item, limit - out.length, depth + 1));
      if (out.length >= limit) break;
    }
    return out.slice(0, limit);
  }
  return [];
}

/** Strings that plausibly denote a filesystem path. Plain prose ("the config
 * looks fine") is skipped so guard does not fire on every sentence. */
export function looksLikePath(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed || trimmed.length > 512) return false;
  if (/[\r\n]/.test(trimmed)) return false;
  if (/^[a-zA-Z]:[\\/]/.test(trimmed) || trimmed.startsWith('/') || trimmed.startsWith('~/')) return true;
  if (trimmed.includes('/') || trimmed.includes('\\')) return true;
  if (trimmed.startsWith('.')) return true;
  return /^[\w@-][\w.@ -]*\.[A-Za-z0-9]{1,8}$/.test(trimmed) && !trimmed.includes(' ');
}
