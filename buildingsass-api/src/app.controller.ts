import { Controller, Get } from '@nestjs/common';

@Controller()
export class AppController {
  @Get()
  getHome() {
    return {
      success: true,
      message: 'Building SaaS API is running successfully',
      version: '1.0.0',
      environment: 'development',
    };
  }
}