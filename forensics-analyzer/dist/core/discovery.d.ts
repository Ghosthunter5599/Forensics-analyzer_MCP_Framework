export interface ToolCapability {
    name: string;
    category: string;
    binary: string;
    isAvailable: boolean;
    version?: string;
    executionMode: 'native_cli' | 'docker' | 'unavailable';
    notes?: string;
}
export declare class DiscoveryEngine {
    private static KNOWN_TOOLS;
    static probeAll(): Record<string, ToolCapability>;
    static getSummary(): {
        total_tools: number;
        available_count: number;
        missing_count: number;
        available_tools: ToolCapability[];
        missing_tools: ToolCapability[];
    };
}
//# sourceMappingURL=discovery.d.ts.map