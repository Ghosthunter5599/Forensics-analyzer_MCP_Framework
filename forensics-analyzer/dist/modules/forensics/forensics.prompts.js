var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
import { PromptDecorator as Prompt } from '@nitrostack/core';
export class ForensicsPrompts {
    async triageFile(args, ctx) {
        return [
            {
                role: 'user',
                content: `Perform forensic triage on file: ${args.file_path}`
            },
            {
                role: 'assistant',
                content: `I will triage this evidence file step by step:
1. Extract hashes & metadata with \`extract_metadata\`.
2. Check hash reputation with \`check_threat_intel\`.
3. Scan for IOCs & malicious scripts with \`scan_iocs\`.
4. Log all evidence actions to the Chain of Custody.`
            }
        ];
    }
}
__decorate([
    Prompt({
        name: 'triage_suspicious_file',
        description: 'Guided multi-stage file forensic triage procedure',
        arguments: [
            {
                name: 'file_path',
                description: 'Path to target evidence artifact',
                required: true
            }
        ]
    }),
    __metadata("design:type", Function),
    __metadata("design:paramtypes", [Object, Object]),
    __metadata("design:returntype", Promise)
], ForensicsPrompts.prototype, "triageFile", null);
//# sourceMappingURL=forensics.prompts.js.map