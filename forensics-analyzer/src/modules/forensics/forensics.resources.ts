import { ResourceDecorator as Resource, ExecutionContext } from '@nitrostack/core';
import * as fs from 'fs';
import * as path from 'path';
import { DiscoveryEngine } from '../../core/discovery.js';

export class ForensicsResources {
  @Resource({
    uri: 'forensics://capabilities',
    name: 'Dynamic Capabilities Matrix',
    description: 'Real-time host forensic tools and runtime capabilities matrix',
    mimeType: 'application/json'
  })
  async getCapabilities(uri: string, ctx: ExecutionContext) {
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

  @Resource({
    uri: 'forensics://custody',
    name: 'Chain of Custody Ledger',
    description: 'Append-only audit log of all forensic operations and checksums',
    mimeType: 'application/json'
  })
  async getCustody(uri: string, ctx: ExecutionContext) {
    ctx.logger.info('Fetching chain of custody log');
    const logPath = path.join(process.cwd(), 'evidence', 'chain_of_custody.jsonl');
    let entries: any[] = [];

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

  @Resource({
    uri: 'forensics://health',
    name: 'Forensic System Readiness',
    description: 'Host diagnostics and forensic tool availability status',
    mimeType: 'application/json'
  })
  async getHealth(uri: string, ctx: ExecutionContext) {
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
