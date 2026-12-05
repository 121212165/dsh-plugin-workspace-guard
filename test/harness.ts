/**
 * Minimal mock dsh context for unit tests. It captures commands, tools,
 * guards and prompt sections so `apply()` can be exercised over a real temp
 * directory without booting the harness.
 * @module test/harness
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export interface CommandReply {
  kind: 'success' | 'error';
  text: string;
}

export interface CapturedCommand {
  name: string;
  description: string;
  input?: { hint?: string };
  handler: (invocation: { rawInput?: string | undefined }) => CommandReply | Promise<CommandReply>;
}

export interface CapturedTool {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<string>;
}

export interface CapturedSection {
  name: string;
  order: number;
  text: () => string;
}

export interface GuardExecution {
  name: string;
  arguments: unknown;
}

export type CapturedGuard = (execution: GuardExecution) => string | undefined;

export interface Harness {
  cwd: string;
  commands: CapturedCommand[];
  tools: CapturedTool[];
  guards: CapturedGuard[];
  sections: CapturedSection[];
  apply(config: Record<string, unknown>): Promise<void>;
  command(name: string): CapturedCommand;
  tool(name: string): CapturedTool;
  guard(): CapturedGuard;
}

export function tempDir(prefix = 'workspace-guard-'): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

export function createHarness(options: { cwd?: string } = {}): Harness {
  const commands: CapturedCommand[] = [];
  const tools: CapturedTool[] = [];
  const guards: CapturedGuard[] = [];
  const sections: CapturedSection[] = [];
  const cwd = options.cwd ?? tempDir('workspace-guard-cwd-');
  let applied = false;

  const ctx = {
    cwd,
    logger: () => ({ info: () => undefined, warn: () => undefined, error: () => undefined, debug: () => undefined }),
    commands: {
      register(definition: CapturedCommand) {
        commands.push(definition);
        return () => undefined;
      },
    },
    tools: {
      register(definition: CapturedTool) {
        tools.push(definition);
        return () => undefined;
      },
      guard(guard: CapturedGuard) {
        guards.push(guard);
        return () => undefined;
      },
    },
    systemPrompt: {
      section(definition: CapturedSection) {
        sections.push(definition);
        return () => undefined;
      },
    },
  };

  const byName = <T extends { name: string }>(items: T[], name: string): T => {
    const found = items.find((item) => item.name === name);
    if (!found) throw new Error(`未注册: ${name}`);
    return found;
  };

  return {
    cwd,
    commands,
    tools,
    guards,
    sections,
    async apply(config) {
      if (applied) return;
      applied = true;
      const { apply } = await import('../src/plugin.ts');
      apply(ctx as never, config as never);
    },
    command: (name) => byName(commands, name),
    tool: (name) => byName(tools, name),
    guard: () => {
      const guard = guards[0];
      if (!guard) throw new Error('未注册 guard');
      return guard;
    },
  };
}
