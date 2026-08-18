import { PromptDecorator as Prompt, ExecutionContext } from '@nitrostack/core';

export class ForensicsPrompts {
  @Prompt({
    name: 'triage_suspicious_file',
    description: 'Guided multi-stage file forensic triage procedure',
    arguments: [
      {
        name: 'file_path',
        description: 'Path to target evidence artifact',
        required: true
      }
    ]
  })
  async triageFile(args: { file_path: string }, ctx: ExecutionContext) {
    return [
      {
        role: 'user' as const,
        content: `Perform forensic triage on file: ${args.file_path}`
      },
      {
        role: 'assistant' as const,
        content: `I will triage this evidence file step by step:
1. Extract hashes & metadata with \`extract_metadata\`.
2. Check hash reputation with \`check_threat_intel\`.
3. Scan for IOCs & malicious scripts with \`scan_iocs\`.
4. Log all evidence actions to the Chain of Custody.`
      }
    ];
  }
}
