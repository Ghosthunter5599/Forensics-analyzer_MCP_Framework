import { DiscoveryEngine } from '../core/discovery.js';
export class SystemHealthCheck {
    name = 'system';
    async check() {
        const summary = DiscoveryEngine.getSummary();
        return {
            status: 'up',
            details: {
                timestamp: new Date().toISOString(),
                host: process.platform,
                arch: process.arch,
                nodeVersion: process.version,
                tools_discovered: `${summary.available_count}/${summary.total_tools}`,
                available_tools: summary.available_tools.map(t => t.name),
                missing_tools: summary.missing_tools.map(t => t.name)
            }
        };
    }
}
//# sourceMappingURL=system.health.js.map