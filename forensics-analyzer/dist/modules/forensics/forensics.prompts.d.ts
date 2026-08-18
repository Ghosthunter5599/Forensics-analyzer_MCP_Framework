import { ExecutionContext } from '@nitrostack/core';
export declare class ForensicsPrompts {
    triageFile(args: {
        file_path: string;
    }, ctx: ExecutionContext): Promise<({
        role: "user";
        content: string;
    } | {
        role: "assistant";
        content: string;
    })[]>;
}
//# sourceMappingURL=forensics.prompts.d.ts.map