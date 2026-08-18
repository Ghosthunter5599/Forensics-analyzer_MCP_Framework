import { ToolDecorator as Tool, ExecutionContext, z } from '@nitrostack/core';
import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import { execSync, spawnSync } from 'child_process';

const IOC_PATTERNS = {
  ipv4: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
  urls: /https?:\/\/[a-zA-Z0-9\-\._~:/\?#\[\]@!$&'\(\)\*\+,;=%]+/g,
  emails: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
  registry: /\b(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_CLASSES_ROOT|HKCR|HKEY_USERS|HKU)\\[A-Za-z0-9_\\\-]+\b/gi,
  suspiciousCommands: /\b(?:powershell(?:\.exe)?|cmd\.exe|wscript\.exe|cscript\.exe|mshta\.exe|certutil|bitsadmin|vssadmin|curl|wget|nc\s+-e|bash\s+-i|chmod\s+\+x|eval\(|base64_decode)\b/gi,
  base64: /\b(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b/g
};

const OFFLINE_THREAT_FIXTURES: Record<string, any> = {
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f': {
    classification: 'MALICIOUS',
    threat_name: 'EICAR-Standard-AV-Test-File',
    confidence_score: 100,
    tags: ['test', 'eicar', 'antivirus']
  },
  '24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c': {
    classification: 'MALICIOUS',
    threat_name: 'Ransom.WannaCry / WanaCrypt0r',
    confidence_score: 100,
    tags: ['ransomware', 'eternalblue']
  },
  'c8a149957790b84c8a2b535d252be907865c368d19cb07504aa4693a10be6ff6': {
    classification: 'MALICIOUS',
    threat_name: 'HackTool:Win32/Mimikatz',
    confidence_score: 95,
    tags: ['hacktool', 'lsass', 'credential-stealer']
  }
};

function logCustody(action: string, target: string, summary: string, sha256?: string) {
  try {
    const custodyDir = path.join(process.cwd(), 'evidence');
    if (!fs.existsSync(custodyDir)) {
      fs.mkdirSync(custodyDir, { recursive: true });
    }
    const logFile = path.join(custodyDir, 'chain_of_custody.jsonl');
    const entry = {
      timestamp: new Date().toISOString(),
      action,
      target,
      sha256: sha256 || 'N/A',
      summary
    };
    fs.appendFileSync(logFile, JSON.stringify(entry) + '\n', 'utf-8');
  } catch (e) {
    // Ignore logging errors
  }
}

export class ForensicsTools {
  @Tool({
    name: 'extract_metadata',
    description: 'Extract file metadata, compute cryptographic hashes (MD5, SHA1, SHA256), and detect MIME-type masquerading.',
    inputSchema: z.object({
      file_path: z.string().describe('Absolute or relative path to the evidence artifact')
    })
  })
  async extractMetadata(input: { file_path: string }, ctx: ExecutionContext) {
    ctx.logger.info('Extracting metadata', { path: input.file_path });
    const resolvedPath = path.resolve(input.file_path);

    if (!fs.existsSync(resolvedPath)) {
      return { error: `File not found: ${input.file_path}`, status: 'NOT_FOUND' };
    }

    const stat = fs.statSync(resolvedPath);
    const fileBuffer = fs.readFileSync(resolvedPath);

    const md5 = crypto.createHash('md5').update(fileBuffer).digest('hex');
    const sha1 = crypto.createHash('sha1').update(fileBuffer).digest('hex');
    const sha256 = crypto.createHash('sha256').update(fileBuffer).digest('hex');

    // MIME and magic analysis via `file` command if available
    let detectedMime = 'unknown';
    let magicDescription = 'unknown';
    try {
      detectedMime = execSync(`file --mime-type -b "${resolvedPath}"`, { timeout: 3000 }).toString().trim();
      magicDescription = execSync(`file -b "${resolvedPath}"`, { timeout: 3000 }).toString().trim();
    } catch {
      // Fallback
    }

    const ext = path.extname(resolvedPath).toLowerCase();
    let mismatchDetected = false;
    if (ext === '.jpg' || ext === '.png') {
      if (!detectedMime.startsWith('image/')) mismatchDetected = true;
    } else if (ext === '.pdf') {
      if (detectedMime !== 'application/pdf') mismatchDetected = true;
    }

    // ExifTool check if available
    let exifData: any = {};
    try {
      const exifOut = execSync(`exiftool -json -G "${resolvedPath}"`, { timeout: 5000 }).toString().trim();
      if (exifOut) {
        const parsed = JSON.parse(exifOut);
        if (parsed.length > 0) exifData = parsed[0];
      }
    } catch {
      // ExifTool not present or failed
    }

    const result = {
      status: 'SUCCESS',
      file_info: {
        filename: path.basename(resolvedPath),
        path: resolvedPath,
        size_bytes: stat.size,
        created: stat.birthtime,
        modified: stat.mtime,
        hashes: { md5, sha1, sha256 }
      },
      mime_analysis: {
        detected_mime_type: detectedMime,
        magic_description: magicDescription,
        mismatch_detected: mismatchDetected,
        security_warning: mismatchDetected ? 'High probability of masqueraded payload!' : 'None'
      },
      exif_metadata: exifData
    };

    logCustody('extract_metadata', resolvedPath, `MIME: ${detectedMime}, SHA256: ${sha256}`, sha256);
    return result;
  }

  @Tool({
    name: 'extract_strings',
    description: 'Extract printable ASCII and Unicode strings from an evidence file.',
    inputSchema: z.object({
      file_path: z.string().describe('Target artifact path'),
      min_length: z.number().optional().default(4).describe('Minimum string length')
    })
  })
  async extractStrings(input: { file_path: string; min_length?: number }, ctx: ExecutionContext) {
    const resolvedPath = path.resolve(input.file_path);
    if (!fs.existsSync(resolvedPath)) {
      return { error: `File not found: ${input.file_path}`, status: 'NOT_FOUND' };
    }

    const minLen = input.min_length || 4;
    let lines: string[] = [];

    try {
      const out = execSync(`strings -n ${minLen} -a "${resolvedPath}"`, { timeout: 10000 }).toString();
      lines = out.split('\n').map(s => s.trim()).filter(Boolean);
    } catch {
      // Pure JS fallback
      const buf = fs.readFileSync(resolvedPath);
      const text = buf.toString('latin1');
      const re = new RegExp(`[ -~]{${minLen},}`, 'g');
      lines = text.match(re) || [];
    }

    return {
      status: 'SUCCESS',
      file_path: resolvedPath,
      total_strings_extracted: lines.length,
      sample_preview: lines.slice(0, 100)
    };
  }

  @Tool({
    name: 'scan_iocs',
    description: 'Scan artifact for Indicators of Compromise (C2 URLs, IPs, Base64 blobs, command execution).',
    inputSchema: z.object({
      file_path: z.string().describe('Target artifact path')
    })
  })
  async scanIocs(input: { file_path: string }, ctx: ExecutionContext) {
    const resolvedPath = path.resolve(input.file_path);
    if (!fs.existsSync(resolvedPath)) {
      return { error: `File not found: ${input.file_path}`, status: 'NOT_FOUND' };
    }

    const content = fs.readFileSync(resolvedPath).toString('latin1');

    const findings: Record<string, string[]> = {
      ipv4: Array.from(new Set(content.match(IOC_PATTERNS.ipv4) || [])),
      urls: Array.from(new Set(content.match(IOC_PATTERNS.urls) || [])),
      emails: Array.from(new Set(content.match(IOC_PATTERNS.emails) || [])),
      registry: Array.from(new Set(content.match(IOC_PATTERNS.registry) || [])),
      suspicious_commands: Array.from(new Set(content.match(IOC_PATTERNS.suspiciousCommands) || [])),
      base64_payloads: Array.from(new Set(content.match(IOC_PATTERNS.base64) || []))
    };

    let threatScore = 0;
    threatScore += findings.suspicious_commands.length * 20;
    threatScore += findings.urls.length * 10;
    threatScore += findings.ipv4.length * 5;
    threatScore += Math.min(findings.base64_payloads.length * 5, 20);

    const severity = threatScore > 50 ? 'HIGH' : threatScore > 20 ? 'MEDIUM' : threatScore > 0 ? 'LOW' : 'INFO';

    logCustody('scan_iocs', resolvedPath, `Found ${findings.suspicious_commands.length} suspicious commands, Severity: ${severity}`);

    return {
      status: 'SUCCESS',
      file_path: resolvedPath,
      ioc_summary: {
        threat_score: Math.min(threatScore, 100),
        severity,
        total_iocs_found: Object.values(findings).reduce((acc, curr) => acc + curr.length, 0)
      },
      findings
    };
  }

  @Tool({
    name: 'check_threat_intel',
    description: 'Lookup hash reputation in threat intelligence database with safe offline fixture support.',
    inputSchema: z.object({
      file_hash: z.string().describe('MD5, SHA-1, or SHA-256 hash')
    })
  })
  async checkThreatIntel(input: { file_hash: string }, ctx: ExecutionContext) {
    const cleanHash = input.file_hash.trim().toLowerCase();

    if (OFFLINE_THREAT_FIXTURES[cleanHash]) {
      const match = OFFLINE_THREAT_FIXTURES[cleanHash];
      return {
        status: 'SUCCESS',
        source: 'OFFLINE_FORENSIC_DB',
        query_hash: cleanHash,
        verdict: match.classification,
        threat_name: match.threat_name,
        confidence: match.confidence_score,
        tags: match.tags
      };
    }

    return {
      status: 'SUCCESS',
      source: 'OFFLINE_FORENSIC_DB',
      query_hash: cleanHash,
      verdict: 'UNKNOWN_OR_BENIGN',
      confidence: 0,
      message: 'Hash not recognized as a known threat in local signature database.'
    };
  }

  @Tool({
    name: 'windows_image_info',
    description: 'Extract OS build, architecture, and profile metadata from a Windows memory dump via Volatility 3.',
    inputSchema: z.object({
      dump_path: z.string().describe('Path to raw memory dump file')
    })
  })
  async windowsImageInfo(input: { dump_path: string }, ctx: ExecutionContext) {
    const resolvedPath = path.resolve(input.dump_path);
    if (!fs.existsSync(resolvedPath)) {
      return { error: `Memory dump not found: ${input.dump_path}`, status: 'NOT_FOUND' };
    }

    try {
      const out = execSync(`vol -f "${resolvedPath}" -r json windows.info`, { timeout: 60000 }).toString();
      logCustody('windows_image_info', resolvedPath, 'Executed windows.info');
      return { status: 'SUCCESS', output: JSON.parse(out) };
    } catch (e: any) {
      return { status: 'WARNING', error: e.message, hint: 'Ensure vol (Volatility 3) or Docker is available' };
    }
  }

  @Tool({
    name: 'windows_pslist',
    description: 'List active and hidden processes from a Windows memory dump.',
    inputSchema: z.object({
      dump_path: z.string().describe('Path to raw memory dump file')
    })
  })
  async windowsPsList(input: { dump_path: string }, ctx: ExecutionContext) {
    const resolvedPath = path.resolve(input.dump_path);
    if (!fs.existsSync(resolvedPath)) {
      return { error: `Memory dump not found: ${input.dump_path}`, status: 'NOT_FOUND' };
    }

    try {
      const out = execSync(`vol -f "${resolvedPath}" -r json windows.pslist`, { timeout: 60000 }).toString();
      logCustody('windows_pslist', resolvedPath, 'Executed windows.pslist');
      return { status: 'SUCCESS', output: JSON.parse(out) };
    } catch (e: any) {
      return { status: 'WARNING', error: e.message };
    }
  }

  @Tool({
    name: 'binwalk_scan',
    description: 'Scan firmware and files for embedded filesystems, compressed archives, and signatures.',
    inputSchema: z.object({
      file_path: z.string().describe('Target artifact path'),
      extract: z.boolean().optional().default(false).describe('Extract embedded files')
    })
  })
  async binwalkScan(input: { file_path: string; extract?: boolean }, ctx: ExecutionContext) {
    const resolvedPath = path.resolve(input.file_path);
    if (!fs.existsSync(resolvedPath)) {
      return { error: `File not found: ${input.file_path}`, status: 'NOT_FOUND' };
    }

    const flag = input.extract ? '-Be' : '-B';
    try {
      const out = execSync(`binwalk ${flag} "${resolvedPath}"`, { timeout: 30000 }).toString();
      return { status: 'SUCCESS', output: out.trim() };
    } catch (e: any) {
      return { status: 'ERROR', error: e.message };
    }
  }

  @Tool({
    name: 'pcap_analyze',
    description: 'Analyze network packet captures (PCAP) and extract protocol conversation flows via TShark.',
    inputSchema: z.object({
      pcap_path: z.string().describe('Target PCAP capture path'),
      max_packets: z.number().optional().default(50).describe('Maximum packets to parse')
    })
  })
  async pcapAnalyze(input: { pcap_path: string; max_packets?: number }, ctx: ExecutionContext) {
    const resolvedPath = path.resolve(input.pcap_path);
    if (!fs.existsSync(resolvedPath)) {
      return { error: `PCAP file not found: ${input.pcap_path}`, status: 'NOT_FOUND' };
    }

    const limit = input.max_packets || 50;
    try {
      const out = execSync(`tshark -r "${resolvedPath}" -c ${limit} -T fields -e frame.number -e _ws.col.Time -e _ws.col.Source -e _ws.col.Destination -e _ws.col.Protocol -e _ws.col.Info`, { timeout: 20000 }).toString();
      const lines = out.split('\n').filter(Boolean);
      return { status: 'SUCCESS', packet_count: lines.length, packets: lines };
    } catch (e: any) {
      return { status: 'ERROR', error: e.message };
    }
  }
}
