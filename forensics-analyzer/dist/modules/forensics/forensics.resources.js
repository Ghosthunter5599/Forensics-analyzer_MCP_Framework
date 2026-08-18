var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { ResourceDecorator as Resource } from '@nitrostack/core';
import * as fs from 'fs';
import * as path from 'path';
import { DiscoveryEngine } from '../../core/discovery.js';
export class ForensicsResources {
    async getCapabilities(uri, ctx) {
        ctx.logger.info('Fetching dynamic capability matrix');
        const summary = DiscoveryEngine.getSummary();
        return {
            contents: [{
                    uri,
                    mimeType: 'application/json',
                    text: JSON.stringify(summary, null, 2)
                }]
        };
    }
    async getCustody(uri, ctx) {
        ctx.logger.info('Fetching chain of custody log');
        const logPath = path.join(process.cwd(), 'evidence', 'chain_of_custody.jsonl');
        let entries = [];
        if (fs.existsSync(logPath)) {
            const content = fs.readFileSync(logPath, 'utf-8');
            entries = content.split('\n').filter(Boolean).map(line => JSON.parse(line));
        }
        return {
            contents: [{
                    uri,
                    mimeType: 'application/json',
                    text: JSON.stringify({ entries, total_records: entries.length }, null, 2)
                }]
        };
    }
    async getHealth(uri, ctx) {
        const summary = DiscoveryEngine.getSummary();
        return {
            contents: [{
                    uri,
                    mimeType: 'application/json',
                    text: JSON.stringify({
                        status: 'HEALTHY',
                        timestamp: new Date().toISOString(),
                        available_tools_count: summary.available_count,
                        total_tools_count: summary.total_tools,
                        available_tools: summary.available_tools.map(t => t.name),
                        missing_tools: summary.missing_tools.map(t => t.name)
                    }, null, 2)
                }]
        };
    }
}
__decorate([
    Resource({
        uri: 'forensics://capabilities',
        name: 'Dynamic Capabilities Matrix',
        description: 'Real-time host forensic tools and runtime capabilities matrix',
        mimeType: 'application/json'
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [String, Object]),
    __metadata("design:returntype", Promise)
], ForensicsResources.prototype, "getCapabilities", null);
__decorate([
    Resource({
        uri: 'forensics://custody',
        name: 'Chain of Custody Ledger',
        description: 'Append-only audit log of all forensic operations and checksums',
        mimeType: 'application/json'
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [String, Object]),
    __metadata("design:returntype", Promise)
], ForensicsResources.prototype, "getCustody", null);
__decorate([
    Resource({
        uri: 'forensics://health',
        name: 'Forensic System Readiness',
        description: 'Host diagnostics and forensic tool availability status',
        mimeType: 'application/json'
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [String, Object]),
    __metadata("design:returntype", Promise)
], ForensicsResources.prototype, "getHealth", null);
//# sourceMappingURL=forensics.resources.js.map