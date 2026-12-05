/**
 * JSONL violation log for workspace-guard. One line per blocked (or would-be
 * blocked) operation. Rotation keeps a single `.1` backup so the file cannot
 * grow without bound in a long-lived profile.
 * @module store
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export interface ViolationEntry {
  /** ISO timestamp of the interception. */
  ts: string;
  /** Tool name that triggered the guard. */
  tool: string;
  kind: 'path' | 'command';
  rule: string;
  target: string;
  reason: string;
}

const MAX_BYTES = 2 * 1024 * 1024;
const READ_TAIL_BYTES = 256 * 1024;

export function expandHome(path: string): string {
  return path.startsWith('~') ? join(homedir(), path.slice(1)) : path;
}

export class ViolationLog {
  readonly root: string;
  readonly file: string;

  constructor(dataPath?: string | undefined) {
    this.root = dataPath ? expandHome(dataPath) : join(homedir(), '.dsh', 'workspace-guard');
    this.file = join(this.root, 'violations.jsonl');
  }

  private rotateIfNeeded(): void {
    try {
      if (existsSync(this.file) && statSync(this.file).size > MAX_BYTES) {
        renameSync(this.file, `${this.file}.1`);
      }
    } catch {
      // A failed rotation must never block the guard decision itself.
    }
  }

  append(entry: ViolationEntry): void {
    try {
      mkdirSync(dirname(this.file), { recursive: true });
      this.rotateIfNeeded();
      appendFileSync(this.file, `${JSON.stringify(entry)}\n`, 'utf8');
    } catch {
      // Logging is best-effort; the guard still returns its denial.
    }
  }

  /** Last `limit` parseable entries, oldest first. */
  tail(limit = 10): ViolationEntry[] {
    if (limit <= 0 || !existsSync(this.file)) return [];
    try {
      const raw = readFileSync(this.file, 'utf8');
      const slice = raw.length > READ_TAIL_BYTES ? raw.slice(-READ_TAIL_BYTES) : raw;
      const lines = slice.split('\n');
      // A tail slice can start mid-line; drop that fragment.
      if (raw.length > READ_TAIL_BYTES) lines.shift();
      const entries: ViolationEntry[] = [];
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line) as Partial<ViolationEntry>;
          if (typeof parsed.ts !== 'string' || typeof parsed.tool !== 'string') continue;
          entries.push({
            ts: parsed.ts,
            tool: parsed.tool,
            kind: parsed.kind === 'command' ? 'command' : 'path',
            rule: typeof parsed.rule === 'string' ? parsed.rule : 'none',
            target: typeof parsed.target === 'string' ? parsed.target : '',
            reason: typeof parsed.reason === 'string' ? parsed.reason : '',
          });
        } catch {
          // Skip corrupt lines rather than failing the command.
        }
      }
      return entries.slice(-limit);
    } catch {
      return [];
    }
  }

  /** Number of entries whose timestamp falls on the given local day. */
  countOn(date: Date = new Date()): number {
    const prefix = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(
      date.getDate(),
    ).padStart(2, '0')}`;
    return this.tail(10_000).filter((entry) => localDayPrefix(entry.ts) === prefix).length;
  }
}

function localDayPrefix(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
}
