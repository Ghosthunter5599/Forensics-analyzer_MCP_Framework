import { Module } from '@nitrostack/core';
import { ForensicsTools } from './forensics.tools.js';
import { ForensicsResources } from './forensics.resources.js';
import { ForensicsPrompts } from './forensics.prompts.js';

@Module({
  name: 'forensics',
  description: 'Digital Forensics and Incident Response (DFIR) Analysis Engine',
  controllers: [ForensicsTools, ForensicsResources, ForensicsPrompts]
})
export class ForensicsModule {}
