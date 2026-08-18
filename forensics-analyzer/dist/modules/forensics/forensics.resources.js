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
export class ForensicsResources {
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
        return {
            contents: [{
                    uri,
                    mimeType: 'application/json',
                    text: JSON.stringify({
                        status: 'HEALTHY',
                        timestamp: new Date().toISOString(),
                        capabilities: [
                            'extract_metadata',
                            'extract_strings',
                            'scan_iocs',
                            'check_threat_intel',
                            'windows_image_info',
                            'windows_pslist',
                            'binwalk_scan',
                            'pcap_analyze'
                        ]
                    }, null, 2)
                }]
        };
    }
}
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