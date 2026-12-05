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
import { type Decision } from './policy.ts';
export declare const name = "workspace-guard";
export declare const inject: string[];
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
export declare const Config: Schema<Schemastery.ObjectS<NoInfer<{
    enabled: Schema<boolean, boolean, "defined">;
    dataPath: Schema<string, string, "plain">;
    protectedGlobs: Schema<string[], string[], "defined">;
    denyGlobs: Schema<string[], string[], "defined">;
    allowGlobs: Schema<string[], string[], "defined">;
    dangerousPatterns: Schema<string[], string[], "defined">;
    blockReads: Schema<boolean, boolean, "defined">;
    promptAlerts: Schema<boolean, boolean, "defined">;
    order: Schema<number, number, "defined">;
}>>, Schemastery.ObjectT<NoInfer<{
    enabled: Schema<boolean, boolean, "defined">;
    dataPath: Schema<string, string, "plain">;
    protectedGlobs: Schema<string[], string[], "defined">;
    denyGlobs: Schema<string[], string[], "defined">;
    allowGlobs: Schema<string[], string[], "defined">;
    dangerousPatterns: Schema<string[], string[], "defined">;
    blockReads: Schema<boolean, boolean, "defined">;
    promptAlerts: Schema<boolean, boolean, "defined">;
    order: Schema<number, number, "defined">;
}>>, "plain">;
interface ResolvedPolicy {
    protectedGlobs: string[];
    denyGlobs: string[];
    allowGlobs: string[];
    dangerousPatterns: string[];
}
export declare function resolvePolicy(config: Config): ResolvedPolicy;
export declare function evaluate(target: string, kind: 'auto' | 'path' | 'command', policy: ResolvedPolicy, cwd: string, blockReads: boolean): Decision;
export declare function formatDecision(decision: Decision): string;
export declare function apply(ctx: Context, config: Config): void;
export {};
//# sourceMappingURL=plugin.d.ts.map