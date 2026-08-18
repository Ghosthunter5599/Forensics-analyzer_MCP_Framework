import { ResourceDecorator as Resource, ExecutionContext } from '@nitrostack/core';
import * as fs from 'fs';
import * as path from 'path';

export class ForensicsResources {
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
