export { name, Config, apply, inject, resolvePolicy, evaluate, formatDecision } from './plugin.ts';
export type { Config as WorkspaceGuardConfig } from './plugin.ts';
export { DEFAULT_DANGEROUS_PATTERNS, DEFAULT_DENY_GLOBS, DEFAULT_PROTECTED_GLOBS, checkCommand, checkPath, detectKind, extractStrings, globToRegExp, isCommandTool, isMutatingTool, looksLikePath, matchGlob, normalizePath, stripKindPrefix, type Decision, type DecisionKind, type PathPolicy, } from './policy.ts';
export { ViolationLog, expandHome, type ViolationEntry } from './store.ts';
//# sourceMappingURL=index.d.ts.map