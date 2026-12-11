import { Body, Controller, Get, HttpCode, Post, Req, UseGuards } from '@nestjs/common';
import { AuthService } from './auth.service';
import type { AuthenticatedRequest } from './jwt-auth.guard';
import { JwtAuthGuard } from './jwt-auth.guard';

interface RegisterBody {
  username?: unknown;
  email?: unknown;
  password?: unknown;
}

// Login accepts either `username` or `email`.
interface CredentialsBody {
  username?: unknown;
  email?: unknown;
  password?: unknown;
}

interface EmailBody {
  email?: unknown;
}

interface VerifyOtpBody {
  email?: unknown;
  otp?: unknown;
}

interface ResetPasswordBody {
  token?: unknown;
  password?: unknown;
}

// Every route answers HTTP 200. Success or failure is reported in the body's `success` field.
@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  @Post('register')
  @HttpCode(200)
  register(@Body() body: RegisterBody) {
    return this.auth.register(body?.username, body?.email, body?.password);
  }

  @Post('verify-otp')
  @HttpCode(200)
  verifyOtp(@Body() body: VerifyOtpBody) {
    return this.auth.verifyOtp(body?.email, body?.otp);
  }

  @Post('resend-otp')
  @HttpCode(200)
  resendOtp(@Body() body: EmailBody) {
    return this.auth.resendOtp(body?.email);
  }

  @Post('login')
  @HttpCode(200)
  login(@Body() body: CredentialsBody) {
    return this.auth.signIn(body?.username ?? body?.email, body?.password);
  }

  @Post('forgot-password')
  @HttpCode(200)
  forgotPassword(@Body() body: EmailBody) {
    return this.auth.forgotPassword(body?.email);
  }

  @Post('reset-password')
  @HttpCode(200)
  resetPassword(@Body() body: ResetPasswordBody) {
    return this.auth.resetPassword(body?.token, body?.password);
  }

  @Get('me')
  @UseGuards(JwtAuthGuard)
  me(@Req() req: AuthenticatedRequest) {
    return this.auth.me(req.user.sub);
  }
}
