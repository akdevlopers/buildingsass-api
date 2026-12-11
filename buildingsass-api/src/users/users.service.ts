import { Injectable } from '@nestjs/common';

export interface User {
  id: number;
  username: string;
  email: string;
  role: string;
  passwordHash: string;
  emailVerified: boolean;
  // Hashes only. The raw codes and tokens are only ever sent by email.
  otpHash: string | null;
  otpExpiresAt: Date | null;
  otpAttempts: number;
  otpSentAt: Date | null;
  passwordResetTokenHash: string | null;
  passwordResetExpiresAt: Date | null;
}

export type NewUser = Pick<User, 'username' | 'email' | 'role' | 'passwordHash' | 'emailVerified'>;

// In-memory store. Data is lost on restart; swap for a database-backed
// repository once a database module is added. The async signatures keep
// callers unchanged when that happens.
@Injectable()
export class UsersService {
  private readonly users = new Map<number, User>();
  private nextId = 1;

  async findByEmail(email: string): Promise<User | undefined> {
    for (const user of this.users.values()) {
      if (user.email === email) return user;
    }
    return undefined;
  }

  async findByUsername(username: string): Promise<User | undefined> {
    for (const user of this.users.values()) {
      if (user.username === username) return user;
    }
    return undefined;
  }

  async findById(id: number): Promise<User | undefined> {
    return this.users.get(id);
  }

  async findByResetTokenHash(tokenHash: string): Promise<User | undefined> {
    for (const user of this.users.values()) {
      if (user.passwordResetTokenHash === tokenHash) return user;
    }
    return undefined;
  }

  async create(data: NewUser): Promise<User> {
    const user: User = {
      id: this.nextId++,
      ...data,
      otpHash: null,
      otpExpiresAt: null,
      otpAttempts: 0,
      otpSentAt: null,
      passwordResetTokenHash: null,
      passwordResetExpiresAt: null,
    };
    this.users.set(user.id, user);
    return user;
  }

  async update(id: number, changes: Partial<Omit<User, 'id'>>): Promise<User | undefined> {
    const user = this.users.get(id);
    if (!user) return undefined;
    Object.assign(user, changes);
    return user;
  }
}
