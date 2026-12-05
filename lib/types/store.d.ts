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
export declare function expandHome(path: string): string;
export declare class ViolationLog {
    readonly root: string;
    readonly file: string;
    constructor(dataPath?: string | undefined);
    private rotateIfNeeded;
    append(entry: ViolationEntry): void;
    /** Last `limit` parseable entries, oldest first. */
    tail(limit?: number): ViolationEntry[];
    /** Number of entries whose timestamp falls on the given local day. */
    countOn(date?: Date): number;
}
//# sourceMappingURL=store.d.ts.map