import {
  BadRequestException,
  ConflictException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { Test, TestingModule } from '@nestjs/testing';
import { MailService } from '../mail/mail.service';
import { UsersService } from '../users/users.service';
import { AuthService } from './auth.service';

const ACCESS_SECRET = 'test-access-secret-that-is-at-least-32-characters';
const REFRESH_SECRET = 'test-refresh-secret-that-is-at-least-32-characters';

// The OTP and reset token only ever go to the mail service, so tests read them from there.
function lastArg(mock: jest.Mock): string {
  const calls = mock.mock.calls;
  return calls[calls.length - 1][1] as string;
}

describe('AuthService', () => {
  let service: AuthService;
  let users: UsersService;
  let jwt: JwtService;
  let sendReset: jest.Mock;
  let sendOtp: jest.Mock;

  beforeEach(async () => {
    const config = {
      getOrThrow: (key: string) =>
        ({ JWT_REFRESH_SECRET: REFRESH_SECRET, JWT_REFRESH_EXPIRES_IN: '7d' })[key],
    };
    sendReset = jest.fn().mockResolvedValue(undefined);
    sendOtp = jest.fn().mockResolvedValue(undefined);

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthService,
        UsersService,
        {
          provide: JwtService,
          useValue: new JwtService({ secret: ACCESS_SECRET, signOptions: { expiresIn: '15m' } }),
        },
        { provide: ConfigService, useValue: config },
        { provide: MailService, useValue: { sendPasswordReset: sendReset, sendOtp } },
      ],
    }).compile();

    service = module.get(AuthService);
    users = module.get(UsersService);
    jwt = module.get(JwtService);
  });

  // Registers, then verifies the emailed OTP, and returns the verify response.
  const registerVerified = async (
    username = 'jane',
    email = 'jane@example.com',
    password = 'correct horse',
  ) => {
    await service.register(username, email, password);
    return service.verifyOtp(email, lastArg(sendOtp));
  };

  describe('register', () => {
    it('sends a 6-digit OTP and returns it outside production, with the timing details', async () => {
      const res = await service.register('jane', 'jane@example.com', 'correct horse');

      expect(res.success).toBe(true);
      expect(res.message).toBe('OTP generated successfully');
      expect(res.data).toEqual({
        email: 'jane@example.com',
        otp: lastArg(sendOtp),
        expires_in: 300,
        resend_after: 60,
      });
      expect(sendOtp).toHaveBeenCalledWith('jane@example.com', expect.stringMatching(/^\d{6}$/));
      expect((await users.findByEmail('jane@example.com'))?.emailVerified).toBe(false);
    });

    it('leaves the OTP out of the response in production, but still sends it by email', async () => {
      const previous = process.env.NODE_ENV;
      process.env.NODE_ENV = 'production';
      try {
        const res = await service.register('jane', 'jane@example.com', 'correct horse');

        expect(res.data).not.toHaveProperty('otp');
        expect(res.data).toEqual({ email: 'jane@example.com', expires_in: 300, resend_after: 60 });
        expect(sendOtp).toHaveBeenCalledWith('jane@example.com', expect.stringMatching(/^\d{6}$/));
      } finally {
        process.env.NODE_ENV = previous;
      }
    });

    it('stores a hash, never the plain password or the OTP', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');

      const stored = await users.findByEmail('jane@example.com');
      expect(stored?.passwordHash).not.toBe('correct horse');
      expect(stored?.otpHash).not.toBe(lastArg(sendOtp));
    });

    it('lowercases the username and the email', async () => {
      await service.register('Jane_Doe', '  Jane@Example.com ', 'correct horse');

      const stored = await users.findByEmail('jane@example.com');
      expect(stored?.username).toBe('jane_doe');
    });

    it('rejects a taken username, even with a different email', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');

      await expect(
        service.register('JANE', 'other@example.com', 'another pass'),
      ).rejects.toBeInstanceOf(ConflictException);
    });

    it('rejects a duplicate email', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');

      await expect(
        service.register('someone', 'JANE@example.com', 'another pass'),
      ).rejects.toBeInstanceOf(ConflictException);
    });

    it('rejects an invalid username, short password or invalid email', async () => {
      await expect(service.register('ab', 'jane@example.com', 'correct horse')).rejects.toBeInstanceOf(
        BadRequestException,
      );
      await expect(service.register('has space', 'jane@example.com', 'correct horse')).rejects.toBeInstanceOf(
        BadRequestException,
      );
      await expect(service.register('jane', 'jane@example.com', 'short')).rejects.toBeInstanceOf(
        BadRequestException,
      );
      await expect(service.register('jane', 'not-an-email', 'correct horse')).rejects.toBeInstanceOf(
        BadRequestException,
      );
    });
  });

  describe('verify OTP', () => {
    it('returns only the access token once the code is correct', async () => {
      const res = await registerVerified();

      expect(res.message).toBe('Email verified');
      expect(Object.keys(res.data)).toEqual(['access_token']);
      const payload = await jwt.verifyAsync(res.data.access_token);
      expect(payload.email).toBe('jane@example.com');
      expect((await users.findByEmail('jane@example.com'))?.emailVerified).toBe(true);
    });

    it('locks the OTP out after too many wrong codes, even the right one', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');
      const correct = lastArg(sendOtp);
      const wrong = correct === '000000' ? '000001' : '000000';

      for (let i = 0; i < 5; i++) {
        await expect(service.verifyOtp('jane@example.com', wrong)).rejects.toBeInstanceOf(
          BadRequestException,
        );
      }
      await expect(service.verifyOtp('jane@example.com', correct)).rejects.toBeInstanceOf(
        BadRequestException,
      );
    });

    it('rejects an expired code', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');
      const user = await users.findByEmail('jane@example.com');
      await users.update(user!.id, { otpExpiresAt: new Date(Date.now() - 1000) });

      await expect(service.verifyOtp('jane@example.com', lastArg(sendOtp))).rejects.toBeInstanceOf(
        BadRequestException,
      );
    });

    it('makes the code single-use', async () => {
      await registerVerified();

      await expect(service.verifyOtp('jane@example.com', lastArg(sendOtp))).rejects.toBeInstanceOf(
        BadRequestException,
      );
    });

    it('rejects a code that is not 6 digits', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');

      await expect(service.verifyOtp('jane@example.com', 'abc')).rejects.toBeInstanceOf(
        BadRequestException,
      );
    });

    it('refuses a new code within 60 seconds of the last one', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');

      await expect(service.resendOtp('jane@example.com')).rejects.toBeInstanceOf(BadRequestException);
      expect(sendOtp).toHaveBeenCalledTimes(1);
    });

    it('resend issues a new code and the code that was sent before stops working', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');
      const first = lastArg(sendOtp);
      const user = await users.findByEmail('jane@example.com');
      await users.update(user!.id, { otpSentAt: new Date(Date.now() - 61_000) });

      await service.resendOtp('jane@example.com');
      expect(sendOtp).toHaveBeenCalledTimes(2);
      const second = lastArg(sendOtp);

      if (first !== second) {
        await expect(service.verifyOtp('jane@example.com', first)).rejects.toBeInstanceOf(
          BadRequestException,
        );
      }
      await expect(service.verifyOtp('jane@example.com', second)).resolves.toMatchObject({
        success: true,
      });
    });
  });

  describe('login', () => {
    it('signs in with the username and password, even before the email is verified', async () => {
      await service.register('jane', 'jane@example.com', 'correct horse');

      const res = await service.signIn('jane', 'correct horse');
      expect(res).toEqual({ success: true, message: 'Login successful', data: null });
    });

    it('signs in with the email and password', async () => {
      await registerVerified();

      const res = await service.signIn('Jane@Example.com', 'correct horse');
      expect(res).toEqual({ success: true, message: 'Login successful', data: null });
    });

    it('rejects a wrong password and an unknown account the same way', async () => {
      await registerVerified();

      await expect(service.signIn('jane', 'wrong pass')).rejects.toBeInstanceOf(UnauthorizedException);
      await expect(service.signIn('jane@example.com', 'wrong pass')).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
      await expect(service.signIn('nobody', 'correct horse')).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
      await expect(service.signIn('nobody@example.com', 'correct horse')).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    });
  });

  it('returns the profile without the password hash', async () => {
    const session = await registerVerified();
    const { sub } = await jwt.verifyAsync(session.data.access_token);

    const res = await service.me(sub);
    expect(res.data.user).toEqual({ id: 1, username: 'jane', email: 'jane@example.com', role: 'user' });
    expect(res.data.user).not.toHaveProperty('passwordHash');
  });

  describe('forgot password', () => {
    it('sends a reset token for a registered email and stores only its hash', async () => {
      await registerVerified();

      const res = await service.forgotPassword('Jane@Example.com');

      expect(res.success).toBe(true);
      expect(sendReset).toHaveBeenCalledTimes(1);
      const token = lastArg(sendReset);
      const stored = await users.findByEmail('jane@example.com');
      expect(stored?.passwordResetTokenHash).toEqual(expect.any(String));
      expect(stored?.passwordResetTokenHash).not.toBe(token);
    });

    it('gives the same response for an unknown email and sends nothing', async () => {
      const res = await service.forgotPassword('nobody@example.com');

      expect(res.success).toBe(true);
      expect(res.message).toBe('If an account exists for that email, a reset link has been sent');
      expect(sendReset).not.toHaveBeenCalled();
    });

    it('rejects an invalid email', async () => {
      await expect(service.forgotPassword('not-an-email')).rejects.toBeInstanceOf(BadRequestException);
    });
  });

  describe('reset password', () => {
    it('sets a new password with the emailed token, and the old one stops working', async () => {
      await registerVerified();
      await service.forgotPassword('jane@example.com');
      const token = lastArg(sendReset);

      const res = await service.resetPassword(token, 'new password 1');

      expect(res.message).toBe('Password reset successful');
      await expect(service.signIn('jane', 'correct horse')).rejects.toBeInstanceOf(UnauthorizedException);
      await expect(service.signIn('jane', 'new password 1')).resolves.toMatchObject({ success: true });
    });

    it('makes the reset token single-use', async () => {
      await registerVerified();
      await service.forgotPassword('jane@example.com');
      const token = lastArg(sendReset);
      await service.resetPassword(token, 'new password 1');

      await expect(service.resetPassword(token, 'another pass')).rejects.toBeInstanceOf(BadRequestException);
    });

    it('rejects an expired reset token', async () => {
      await registerVerified();
      await service.forgotPassword('jane@example.com');
      const token = lastArg(sendReset);
      const user = await users.findByEmail('jane@example.com');
      await users.update(user!.id, { passwordResetExpiresAt: new Date(Date.now() - 1000) });

      await expect(service.resetPassword(token, 'new password 1')).rejects.toBeInstanceOf(BadRequestException);
    });

    it('rejects an unknown token and a short new password', async () => {
      await registerVerified();
      await service.forgotPassword('jane@example.com');
      const token = lastArg(sendReset);

      await expect(service.resetPassword('not-a-real-token', 'new password 1')).rejects.toBeInstanceOf(
        BadRequestException,
      );
      await expect(service.resetPassword(token, 'short')).rejects.toBeInstanceOf(BadRequestException);
    });
  });
});
