import { McpApp, Module, ConfigModule } from '@nitrostack/core';
import { ForensicsModule } from './modules/forensics/forensics.module.js';
import { SystemHealthCheck } from './health/system.health.js';

/**
 * Root Application Module
 * 
 * Bootstraps the NitroStack MCP server with Digital Forensics capabilities.
 */
@McpApp({
  module: AppModule,
  server: {
    name: 'forensics-analyzer',
    version: '1.0.0'
  },
  logging: {
    level: 'info'
  }
})
@Module({
  name: 'app',
  description: 'Root Digital Forensics Application Module',
  imports: [
    ConfigModule.forRoot(),
    ForensicsModule
  ],
  providers: [
    SystemHealthCheck
  ]
})
export class AppModule {}
