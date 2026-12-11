import {
  BadRequestException,
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcrypt';
import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { MailService } from '../mail/mail.service';
import { User, UsersService } from '../users/users.service';

const BCRYPT_ROUNDS = 12;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_PATTERN = /^[a-z0-9_.]{3,30}$/;
const MIN_PASSWORD_LENGTH = 8;
// bcrypt only uses the first 72 bytes of a password.
const MAX_PASSWORD_BYTES = 72;
const DEFAULT_ROLE = 'user';
const RESET_TOKEN_TTL_MS = 15 * 60 * 1000;
const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_RESEND_AFTER_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const INVALID_OTP_MESSAGE = 'Invalid or expired OTP';

export interface JwtPayload {
  sub: number;
  email: string;
}

export interface AuthUser {
  id: number;
  username: string;
  email: string;
  role: string;
}

export interface ApiResponse<T> {
  success: true;
  message: string;
  data: T;
}

export interface OtpData {
  email: string;
  // Only present outside production. See otpData().
  otp?: string;
  expires_in: number;
  resend_after: number;
}

@Injectable()
export class AuthService {
  private dummyHash?: Promise<string>;

  constructor(
    private readonly users: UsersService,
    private readonly jwt: JwtService,
    private readonly mail: MailService,
  ) {}

  // Step 1 of sign-up: creates an unverified account and emails a one-time code.
  async register(username: unknown, email: unknown, password: unknown): Promise<ApiResponse<OtpData>> {
    const normalizedUsername = parseUsername(username);
    const normalizedEmail = parseEmail(email);
    parsePassword(password);

    if (await this.users.findByUsername(normalizedUsername)) {
      throw new ConflictException('Username is already taken');
    }
    if (await this.users.findByEmail(normalizedEmail)) {
      throw new ConflictException('Email is already registered');
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const user = await this.users.create({
      username: normalizedUsername,
      email: normalizedEmail,
      role: DEFAULT_ROLE,
      passwordHash,
      emailVerified: false,
    });
    const code = await this.sendOtpTo(user);

    return { success: true, message: 'OTP generated successfully', data: otpData(normalizedEmail, code) };
  }

  // Asks for a new code, e.g. after the last one expired. Same response either way.
  async resendOtp(email: unknown): Promise<ApiResponse<null>> {
    const normalizedEmail = parseEmail(email);
    const user = await this.users.findByEmail(normalizedEmail);
    if (user && !user.emailVerified) {
      const waitMs = (user.otpSentAt?.getTime() ?? 0) + OTP_RESEND_AFTER_MS - Date.now();
      if (waitMs > 0) {
        throw new BadRequestException(`Please wait ${Math.ceil(waitMs / 1000)} seconds before requesting a new OTP`);
      }
      await this.sendOtpTo(user);
    }
    return { success: true, message: 'If the account is waiting for verification, a new OTP has been sent', data: null };
  }

  // Step 2 of sign-up: a correct code verifies the email and returns only the access token.
  async verifyOtp(email: unknown, otp: unknown): Promise<ApiResponse<{ access_token: string }>> {
    const normalizedEmail = parseEmail(email);
    if (typeof otp !== 'string' || !/^\d{6}$/.test(otp)) {
      throw new BadRequestException('otp must be a 6-digit code');
    }

    const user = await this.users.findByEmail(normalizedEmail);
    if (
      !user ||
      user.emailVerified ||
      !user.otpHash ||
      !user.otpExpiresAt ||
      user.otpExpiresAt.getTime() < Date.now() ||
      user.otpAttempts >= OTP_MAX_ATTEMPTS
    ) {
      throw new BadRequestException(INVALID_OTP_MESSAGE);
    }

    if (!sameHash(hashSecret(otp), user.otpHash)) {
      await this.users.update(user.id, { otpAttempts: user.otpAttempts + 1 });
      throw new BadRequestException(INVALID_OTP_MESSAGE);
    }

    await this.users.update(user.id, {
      emailVerified: true,
      otpHash: null,
      otpExpiresAt: null,
      otpAttempts: 0,
    });
    const payload: JwtPayload = { sub: user.id, email: user.email };
    return { success: true, message: 'Email verified', data: { access_token: await this.jwt.signAsync(payload) } };
  }

  // Accepts either the username or the email in `login`.
  async signIn(login: unknown, password: unknown): Promise<ApiResponse<null>> {
    const candidate = typeof password === 'string' ? password : '';

    const user = await this.findForLogin(login);
    // Always run a bcrypt compare, so an unknown account takes as long as a wrong password.
    const matches = await bcrypt.compare(
      candidate,
      user?.passwordHash ?? (await this.getDummyHash()),
    );

    if (!user || !matches) {
      throw new UnauthorizedException('Invalid username/email or password');
    }
    // Login only confirms the credentials. Tokens are issued by verify-otp.
    return { success: true, message: 'Login successful', data: null };
  }

  async me(userId: number): Promise<ApiResponse<{ user: AuthUser }>> {
    const user = await this.users.findById(userId);
    if (!user) {
      throw new UnauthorizedException();
    }
    return { success: true, message: 'Profile fetched', data: { user: toAuthUser(user) } };
  }

  // Always returns the same response, so the endpoint does not reveal which emails are registered.
  async forgotPassword(email: unknown): Promise<ApiResponse<null>> {
    const normalizedEmail = parseEmail(email);
    const user = await this.users.findByEmail(normalizedEmail);

    if (user) {
      const token = randomBytes(32).toString('hex');
      await this.users.update(user.id, {
        passwordResetTokenHash: hashSecret(token),
        passwordResetExpiresAt: new Date(Date.now() + RESET_TOKEN_TTL_MS),
      });
      await this.mail.sendPasswordReset(user.email, token);
    }

    return {
      success: true,
      message: 'If an account exists for that email, a reset link has been sent',
      data: null,
    };
  }

  async resetPassword(token: unknown, password: unknown): Promise<ApiResponse<null>> {
    if (typeof token !== 'string' || token.length === 0) {
      throw new BadRequestException('token is required');
    }
    parsePassword(password);

    const user = await this.users.findByResetTokenHash(hashSecret(token));
    const expiresAt = user?.passwordResetExpiresAt;
    if (!user || !expiresAt || expiresAt.getTime() < Date.now()) {
      throw new BadRequestException('Invalid or expired reset token');
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    // Clearing the token makes it single-use.
    await this.users.update(user.id, {
      passwordHash,
      passwordResetTokenHash: null,
      passwordResetExpiresAt: null,
    });

    return { success: true, message: 'Password reset successful', data: null };
  }

  private async sendOtpTo(user: User): Promise<string> {
    const code = randomInt(0, 1_000_000).toString().padStart(6, '0');
    await this.users.update(user.id, {
      otpHash: hashSecret(code),
      otpExpiresAt: new Date(Date.now() + OTP_TTL_MS),
      otpAttempts: 0,
      otpSentAt: new Date(),
    });
    await this.mail.sendOtp(user.email, code);
    return code;
  }

  private async findForLogin(login: unknown): Promise<User | undefined> {
    if (typeof login !== 'string') return undefined;
    const identifier = login.trim().toLowerCase();
    if (identifier.length === 0) return undefined;
    // Usernames cannot contain @, so the presence of @ tells an email from a username.
    return identifier.includes('@')
      ? this.users.findByEmail(identifier)
      : this.users.findByUsername(identifier);
  }

  private getDummyHash(): Promise<string> {
    this.dummyHash ??= bcrypt.hash('unused-placeholder-password', BCRYPT_ROUNDS);
    return this.dummyHash;
  }
}

// The OTP is included in the response only outside production, so it can be tested in
// Postman. In production it is only ever sent by email, otherwise anyone could verify any address.
function otpData(email: string, code: string): OtpData {
  const exposeOtp = process.env.NODE_ENV !== 'production';
  return {
    email,
    ...(exposeOtp ? { otp: code } : {}),
    expires_in: OTP_TTL_MS / 1000,
    resend_after: OTP_RESEND_AFTER_MS / 1000,
  };
}

// Only hashes are stored, so a leaked user table cannot be used to reset passwords or verify emails.
function hashSecret(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function sameHash(a: string, b: string): boolean {
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

function toAuthUser(user: User): AuthUser {
  return { id: user.id, username: user.username, email: user.email, role: user.role };
}

function parseEmail(value: unknown): string {
  if (typeof value !== 'string') {
    throw new BadRequestException('email must be a string');
  }
  const email = value.trim().toLowerCase();
  if (!EMAIL_PATTERN.test(email)) {
    throw new BadRequestException('email is not valid');
  }
  return email;
}

function parseUsername(value: unknown): string {
  if (typeof value !== 'string') {
    throw new BadRequestException('username must be a string');
  }
  const username = value.trim().toLowerCase();
  if (!USERNAME_PATTERN.test(username)) {
    throw new BadRequestException('username must be 3 to 30 letters, numbers, dots or underscores');
  }
  return username;
}

function parsePassword(value: unknown): asserts value is string {
  if (typeof value !== 'string') {
    throw new BadRequestException('password must be a string');
  }
  if (value.length < MIN_PASSWORD_LENGTH) {
    throw new BadRequestException(`password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  if (Buffer.byteLength(value, 'utf8') > MAX_PASSWORD_BYTES) {
    throw new BadRequestException(`password must be at most ${MAX_PASSWORD_BYTES} bytes`);
  }
}
