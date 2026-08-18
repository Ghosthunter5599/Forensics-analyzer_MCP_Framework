import { ExecutionContext } from '@nitrostack/core';
export declare class ForensicsTools {
    extractMetadata(input: {
        file_path: string;
    }, ctx: ExecutionContext): Promise<{
        status: string;
        file_info: {
            filename: string;
            path: string;
            size_bytes: number;
            created: Date;
            modified: Date;
            hashes: {
                md5: string;
                sha1: string;
                sha256: string;
            };
        };
        mime_analysis: {
            detected_mime_type: string;
            magic_description: string;
            mismatch_detected: boolean;
            security_warning: string;
        };
        exif_metadata: any;
    } | {
        error: string;
        status: string;
    }>;
    extractStrings(input: {
        file_path: string;
        min_length?: number;
    }, ctx: ExecutionContext): Promise<{
        error: string;
        status: string;
        file_path?: undefined;
        total_strings_extracted?: undefined;
        sample_preview?: undefined;
    } | {
        status: string;
        file_path: string;
        total_strings_extracted: number;
        sample_preview: string[];
        error?: undefined;
    }>;
    scanIocs(input: {
        file_path: string;
    }, ctx: ExecutionContext): Promise<{
        error: string;
        status: string;
        file_path?: undefined;
        ioc_summary?: undefined;
        findings?: undefined;
    } | {
        status: string;
        file_path: string;
        ioc_summary: {
            threat_score: number;
            severity: string;
            total_iocs_found: number;
        };
        findings: Record<string, string[]>;
        error?: undefined;
    }>;
    checkThreatIntel(input: {
        file_hash: string;
    }, ctx: ExecutionContext): Promise<{
        status: string;
        source: string;
        query_hash: string;
        verdict: any;
        threat_name: any;
        confidence: any;
        tags: any;
        message?: undefined;
    } | {
        status: string;
        source: string;
        query_hash: string;
        verdict: string;
        confidence: number;
        message: string;
        threat_name?: undefined;
        tags?: undefined;
    }>;
    windowsImageInfo(input: {
        dump_path: string;
    }, ctx: ExecutionContext): Promise<{
        error: string;
        status: string;
        output?: undefined;
        hint?: undefined;
    } | {
        status: string;
        output: any;
        error?: undefined;
        hint?: undefined;
    } | {
        status: string;
        error: any;
        hint: string;
        output?: undefined;
    }>;
    windowsPsList(input: {
        dump_path: string;
    }, ctx: ExecutionContext): Promise<{
        status: string;
        output: any;
        error?: undefined;
    } | {
        status: string;
        error: any;
        output?: undefined;
    }>;
    binwalkScan(input: {
        file_path: string;
        extract?: boolean;
    }, ctx: ExecutionContext): Promise<{
        status: string;
        output: string;
        error?: undefined;
    } | {
        status: string;
        error: any;
        output?: undefined;
    }>;
    pcapAnalyze(input: {
        pcap_path: string;
        max_packets?: number;
    }, ctx: ExecutionContext): Promise<{
        status: string;
        packet_count: number;
        packets: string[];
        error?: undefined;
    } | {
        status: string;
        error: any;
        packet_count?: undefined;
        packets?: undefined;
    }>;
}
//# sourceMappingURL=forensics.tools.d.ts.map