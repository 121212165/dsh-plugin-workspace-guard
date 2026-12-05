/**
 * dsh wiring for workspace-guard: one monotonic tool guard plus three user
 * commands and one model-facing check tool.
 *
 * The guard is synchronous by contract, so it only does pure matching and a
 * best-effort JSONL append. It never executes, deletes or rewrites anything.
 * @module plugin
 */
import type { Context } from '@deepseek-ai/cordis';
import Schema from '@deepseek-ai/schemastery';
import { defineTool } from '@deepseek-ai/dsh-tools';
import type {} from '@deepseek-ai/dsh-commands';
import type {} from '@deepseek-ai/dsh-system-prompt';

import {
  DEFAULT_DANGEROUS_PATTERNS,
  DEFAULT_DENY_GLOBS,
  DEFAULT_PROTECTED_GLOBS,
  checkCommand,
  checkPath,
  detectKind,
  extractStrings,
  isCommandTool,
  isMutatingTool,
  looksLikePath,
  splitCommandTokens,
  stripKindPrefix,
  type Decision,
  type PathPolicy,
} from './policy.ts';
import { ViolationLog, expandHome, type ViolationEntry } from './store.ts';

export const name = 'workspace-guard';
export const inject = ['commands', 'tools', 'systemPrompt'];

export interface Config {
  enabled: boolean;
  /** Directory for violations.jsonl. Defaults to ~/.dsh/workspace-guard. */
  dataPath?: string;
  protectedGlobs: string[];
  denyGlobs: string[];
  allowGlobs: string[];
  dangerousPatterns: string[];
  /** Deny protected paths even for read-only tools. */
  blockReads: boolean;
  promptAlerts: boolean;
  order: number;
}

export const Config = Schema.object({
  enabled: Schema.boolean().default(true),
  dataPath: Schema.string(),
  protectedGlobs: Schema.array(Schema.string()).default([]),
  denyGlobs: Schema.array(Schema.string()).default([]),
  allowGlobs: Schema.array(Schema.string()).default([]),
  dangerousPatterns: Schema.array(Schema.string()).default([]),
  blockReads: Schema.boolean().default(false),
  promptAlerts: Schema.boolean().default(true),
  order: Schema.number().default(640),
});

interface ResolvedPolicy {
  protectedGlobs: string[];
  denyGlobs: string[];
  allowGlobs: string[];
  dangerousPatterns: string[];
}

export function resolvePolicy(config: Config): ResolvedPolicy {
  return {
    protectedGlobs: config.protectedGlobs.length ? config.protectedGlobs : [...DEFAULT_PROTECTED_GLOBS],
    denyGlobs: config.denyGlobs.length ? config.denyGlobs : [...DEFAULT_DENY_GLOBS],
    allowGlobs: config.allowGlobs,
    dangerousPatterns: config.dangerousPatterns.length
      ? config.dangerousPatterns
      : [...DEFAULT_DANGEROUS_PATTERNS],
  };
}

function projectCwd(ctx: Context): string {
  const cwd = (ctx as unknown as { cwd?: unknown }).cwd;
  return typeof cwd === 'string' && cwd ? cwd : process.cwd();
}

export function evaluate(
  target: string,
  kind: 'auto' | 'path' | 'command',
  policy: ResolvedPolicy,
  cwd: string,
  blockReads: boolean,
): Decision {
  const resolvedKind = kind === 'auto' ? detectKind(target) : kind;
  const clean = stripKindPrefix(target);
  if (resolvedKind === 'command') return checkCommand(clean, policy.dangerousPatterns);
  const pathPolicy: PathPolicy = {
    cwd,
    protectedGlobs: policy.protectedGlobs,
    denyGlobs: policy.denyGlobs,
    allowGlobs: policy.allowGlobs,
    mutating: true,
    blockReads,
  };
  return checkPath(clean, pathPolicy);
}

export function formatDecision(decision: Decision): string {
  return [
    `判定：${decision.allow ? '放行' : '拦截'}`,
    `类型：${decision.kind}`,
    `目标：${decision.target}`,
    `规则：${decision.rule}`,
    `原因：${decision.reason}`,
  ].join('\n');
}

export function apply(ctx: Context, config: Config): void {
  const log = ctx.logger('workspace-guard');
  if (!config.enabled) {
    log.info('disabled by config');
    return;
  }

  const policy = resolvePolicy(config);
  const store = new ViolationLog(config.dataPath);
  const home = expandHome('~');

  const inspect = (tool: string, strings: readonly string[]): Decision | null => {
    const commandTool = isCommandTool(tool);
    const mutating = isMutatingTool(tool);
    for (const raw of strings) {
      if (commandTool) {
        const commandDecision = checkCommand(raw, policy.dangerousPatterns);
        if (!commandDecision.allow) return commandDecision;
        // A shell command reaches protected paths even through read-only verbs
        // (`cat .env`), so every path-like token counts as mutating.
        for (const token of splitCommandTokens(raw)) {
          if (!looksLikePath(token)) continue;
          const decision = checkPath(token, {
            cwd: projectCwd(ctx),
            protectedGlobs: policy.protectedGlobs,
            denyGlobs: policy.denyGlobs,
            allowGlobs: policy.allowGlobs,
            mutating: true,
            blockReads: config.blockReads,
          });
          if (!decision.allow) return decision;
        }
        continue;
      }
      if (!looksLikePath(raw)) continue;
      const decision = checkPath(raw, {
        cwd: projectCwd(ctx),
        protectedGlobs: policy.protectedGlobs,
        denyGlobs: policy.denyGlobs,
        allowGlobs: policy.allowGlobs,
        mutating,
        blockReads: config.blockReads,
      });
      if (!decision.allow) return decision;
    }
    return null;
  };

  const record = (tool: string, decision: Decision): void => {
    const entry: ViolationEntry = {
      ts: new Date().toISOString(),
      tool,
      kind: decision.kind,
      rule: decision.rule,
      target: decision.target,
      reason: decision.reason,
    };
    store.append(entry);
  };

  ctx.tools.guard((exec) => {
    try {
      const strings = extractStrings(exec.arguments);
      const decision = inspect(exec.name, strings);
      if (!decision) return undefined;
      record(exec.name, decision);
      return `[workspace-guard] ${decision.reason}（规则：${decision.rule}）`;
    } catch {
      // A guard exception would fail the whole tool pipeline; fail open here
      // and let the JSONL log stay behind instead.
      return undefined;
    }
  });

  const reply = (text: string, ok = true): { kind: 'success' | 'error'; text: string } => ({
    kind: ok ? 'success' : 'error',
    text,
  });

  const guarded = (
    handler: (input: string) => { kind: 'success' | 'error'; text: string },
  ): ((invocation: { rawInput?: string | undefined }) => { kind: 'success' | 'error'; text: string }) => {
    return (invocation) => {
      try {
        return handler(String(invocation.rawInput ?? '').trim());
      } catch (error) {
        return reply(`workspace-guard 命令内部出错：${String(error)}`, false);
      }
    };
  };

  ctx.commands.register({
    name: 'guard',
    description: '查看工作区护栏状态：启用状态、规则数量、审计日志位置与今日拦截次数',
    handler: guarded(() => {
      const today = store.countOn();
      return reply(
        [
          '## workspace-guard',
          `状态：启用`,
          `受保护 glob：${policy.protectedGlobs.length} 条`,
          `硬拒绝 glob：${policy.denyGlobs.length} 条`,
          `放行 glob：${policy.allowGlobs.length} 条`,
          `危险命令模式：${policy.dangerousPatterns.length} 条`,
          `只读也拦：${config.blockReads ? '是' : '否'}`,
          `日志：${store.file}`,
          `今日拦截：${today} 次`,
          '',
          '用法：/guard-check <路径或命令> · /guard-log [条数]',
        ].join('\n'),
      );
    }),
  });

  ctx.commands.register({
    name: 'guard-check',
    description: '预演护栏判定：/guard-check <路径|cmd:命令>（不会真正执行）',
    input: { hint: '<路径|cmd:命令>' },
    handler: guarded((input) => {
      if (!input) return reply('用法：/guard-check <路径|cmd:命令>，例如 /guard-check .env 或 /guard-check "cmd:rm -rf ~"', false);
      const decision = evaluate(input, 'auto', policy, projectCwd(ctx), config.blockReads);
      return reply(formatDecision(decision), decision.allow);
    }),
  });

  ctx.commands.register({
    name: 'guard-log',
    description: '查看最近的护栏拦截记录：/guard-log [条数，默认 10]',
    input: { hint: '[条数]' },
    handler: guarded((input) => {
      const parsed = Number.parseInt(input, 10);
      const limit = Number.isFinite(parsed) ? Math.max(1, Math.min(50, parsed)) : 10;
      const entries = store.tail(limit);
      if (!entries.length) return reply('暂无拦截记录。');
      const lines = entries.map((entry, index) => {
        const time = entry.ts.replace('T', ' ').replace(/\.\d+Z$/, 'Z');
        return `${index + 1}. ${time} · ${entry.tool} · ${entry.kind} · ${entry.rule}\n   ${entry.target}`;
      });
      return reply(['## 最近拦截', ...lines, '', `日志：${store.file}`].join('\n'));
    }),
  });

  ctx.tools.register(
    defineTool({
      name: 'workspace_guard_check',
      description:
        '预演工作区护栏判定：给定一个路径或 shell 命令，返回是否会被 workspace-guard 拦截及原因。写文件、删除、执行命令前可先自查，不会真正执行目标。',
      parameters: {
        target: {
          type: 'string',
          required: true,
          description: '要检查的路径或命令；命令建议加 cmd: 前缀',
        },
        kind: {
          type: 'string',
          description: '判定类型：auto（默认）/ path / command',
        },
      },
      output: {
        schema: { type: 'string' } as const,
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      async execute(args: { target: string; kind?: string }) {
        const kind = args.kind === 'path' || args.kind === 'command' ? args.kind : 'auto';
        const decision = evaluate(String(args.target ?? ''), kind, policy, projectCwd(ctx), config.blockReads);
        return `${formatDecision(decision)}\n\ncwd：${projectCwd(ctx)}\n日志：${store.file}`;
      },
    }),
  );

  ctx.systemPrompt.section({
    name: 'workspace-guard',
    order: config.order,
    text: () => {
      if (!config.promptAlerts) return '';
      try {
        const today = store.countOn();
        if (!today) return '';
        return [
          '## 工作区护栏（workspace-guard）',
          `今天已拦截 ${today} 次敏感路径或危险命令操作。`,
          `受保护范围包括 ${policy.protectedGlobs.length} 类文件（.env、私钥、云凭据等）。`,
          '继续操作前先用 workspace_guard_check 或 /guard-check 自查目标。',
          `拦截记录：${store.file}`,
        ].join('\n');
      } catch {
        return '';
      }
    },
  });

  log.info(`enabled · ${policy.protectedGlobs.length} protected globs · log ${store.file} · home ${home}`);
}
