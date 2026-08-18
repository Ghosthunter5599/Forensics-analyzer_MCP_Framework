import { spawnSync } from 'child_process';
export class DiscoveryEngine {
    static KNOWN_TOOLS = [
        { name: 'exiftool', category: 'File Metadata', binary: 'exiftool', flag: '-ver' },
        { name: 'strings', category: 'Static Analysis', binary: 'strings', flag: '--version' },
        { name: 'file', category: 'File Magic', binary: 'file', flag: '--version' },
        { name: 'volatility3', category: 'Memory Forensics', binary: 'vol', flag: '-h' },
        { name: 'binwalk', category: 'Firmware & Carving', binary: 'binwalk', flag: '--help' },
        { name: 'tshark', category: 'Network Forensics', binary: 'tshark', flag: '--version' },
        { name: 'objdump', category: 'Binary Analysis', binary: 'objdump', flag: '--version' },
        { name: 'gdb', category: 'Binary Debugging', binary: 'gdb', flag: '--version' },
        { name: 'yara', category: 'Pattern Matching', binary: 'yara', flag: '--version' },
        { name: 'clamscan', category: 'Antivirus', binary: 'clamscan', flag: '--version' },
        { name: 'tesseract', category: 'OCR Forensics', binary: 'tesseract', flag: '--version' }
    ];
    static probeAll() {
        const capabilities = {};
        for (const tool of this.KNOWN_TOOLS) {
            try {
                const whichRes = spawnSync('which', [tool.binary], { timeout: 1000, encoding: 'utf-8' });
                if (whichRes.status === 0 && whichRes.stdout.trim()) {
                    const verRes = spawnSync(tool.binary, [tool.flag], { timeout: 1500, encoding: 'utf-8' });
                    const verLine = (verRes.stdout || verRes.stderr || '').split('\n')[0].trim().slice(0, 50);
                    capabilities[tool.name] = {
                        name: tool.name,
                        category: tool.category,
                        binary: tool.binary,
                        isAvailable: true,
                        version: verLine || 'Detected',
                        executionMode: 'native_cli'
                    };
                }
                else {
                    capabilities[tool.name] = {
                        name: tool.name,
                        category: tool.category,
                        binary: tool.binary,
                        isAvailable: false,
                        executionMode: 'unavailable',
                        notes: `Binary '${tool.binary}' not found in PATH`
                    };
                }
            }
            catch (e) {
                capabilities[tool.name] = {
                    name: tool.name,
                    category: tool.category,
                    binary: tool.binary,
                    isAvailable: false,
                    executionMode: 'unavailable',
                    notes: e.message
                };
            }
        }
        return capabilities;
    }
    static getSummary() {
        const caps = this.probeAll();
        const available = Object.values(caps).filter(c => c.isAvailable);
        const missing = Object.values(caps).filter(c => !c.isAvailable);
        return {
            total_tools: Object.keys(caps).length,
            available_count: available.length,
            missing_count: missing.length,
            available_tools: available,
            missing_tools: missing
        };
    }
}
//# sourceMappingURL=discovery.js.map