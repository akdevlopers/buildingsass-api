import { Injectable, Logger } from '@nestjs/common';

// No email provider is configured yet. In development the messages are written
// to the log so the flows can be tested. Production refuses to run without a real
// provider, so a code or reset email can never be silently dropped.
@Injectable()
export class MailService {
  private readonly logger = new Logger(MailService.name);

  async sendOtp(email: string, code: string): Promise<void> {
    this.deliver(email, `Your verification code is ${code}`);
  }

  async sendPasswordReset(email: string, token: string): Promise<void> {
    this.deliver(email, `Password reset token: ${token}`);
  }

  private deliver(email: string, text: string): void {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('No mail provider is configured for production');
    }
    this.logger.log(`To ${email}: ${text}`);
  }
}
