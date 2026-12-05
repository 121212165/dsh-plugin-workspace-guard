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
export declare const DEFAULT_PROTECTED_GLOBS: readonly string[];
/** Built-in hard deny globs. Empty by default: users opt in. */
export declare const DEFAULT_DENY_GLOBS: readonly string[];
/** Dangerous command patterns. Kept deliberately narrow so ordinary work is
 * not blocked; every pattern is a well-known destructive or remote-code
 * execution form. */
export declare const DEFAULT_DANGEROUS_PATTERNS: readonly string[];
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
export declare function globToRegExp(glob: string): RegExp;
export declare function matchGlob(glob: string, target: string): boolean;
/** Normalize a user/model supplied path against `cwd`, using forward slashes
 * so globs behave the same on Windows and POSIX. */
export declare function normalizePath(input: string, cwd: string): string;
/** True when a tool name can mutate the workspace. Unknown names count as
 * mutating only when they look like a shell/exec tool; that keeps read-only
 * lookups from being blocked on protected paths. */
export declare function isMutatingTool(tool: string): boolean;
export declare function isCommandTool(tool: string): boolean;
/** Decide for one concrete path. */
export declare function checkPath(target: string, policy: PathPolicy): Decision;
/** Decide for one shell command string. */
export declare function checkCommand(command: string, patterns: readonly string[]): Decision;
/** Heuristic for `/guard-check` and `workspace_guard_check`: commands start
 * with a known shell verb; everything else is treated as a path. Explicit
 * `cmd:` / `path:` prefixes always win. */
export declare function detectKind(input: string): DecisionKind;
export declare function stripKindPrefix(input: string): string;
/** Split a shell command into word tokens, honouring single/double quotes and
 * treating shell operators as separators. Quoted prose stays one token, so
 * `git commit -m "document .env parsing"` is not mistaken for a path, while
 * `cat .env` and `echo X=1 > .env` still surface the protected path. */
export declare function splitCommandTokens(command: string): string[];
/** Recursively collect string arguments for guard inspection. Bounded so a
 * pathological argument tree cannot stall the tool pipeline. */
export declare function extractStrings(value: unknown, limit?: number, depth?: number): string[];
/** Strings that plausibly denote a filesystem path. Plain prose ("the config
 * looks fine") is skipped so guard does not fire on every sentence. */
export declare function looksLikePath(text: string): boolean;
//# sourceMappingURL=policy.d.ts.map