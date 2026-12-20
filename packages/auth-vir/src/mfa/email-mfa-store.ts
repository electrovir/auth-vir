import {type MaybePromise} from '@augment-vir/common';
import {type UtcIsoString} from 'date-vir';

/**
 * A pending email MFA code persisted by the consumer. Only the hash of the code is stored, never
 * the plaintext.
 *
 * @category MFA
 */
export type EmailCodeRecord = Readonly<{
    /** Hashed plaintext code. */
    codeHash: string;
    expiresAt: UtcIsoString;
    attempts: number;
    issuedAt: UtcIsoString;
}>;

/**
 * Persistence interface for in-flight email MFA codes. At most one in-flight code per user.
 *
 * @category MFA
 */
export type EmailMfaStore<UserId extends string | number = string | number> = Readonly<{
    /** Replaces the user's in-flight code, if they have one. */
    set: (userId: UserId, record: Readonly<EmailCodeRecord>) => MaybePromise<void>;
    /** `undefined` when the user has no in-flight code. */
    get: (userId: UserId) => MaybePromise<EmailCodeRecord | undefined>;
    /** Removes the user's in-flight code. */
    clear: (userId: UserId) => MaybePromise<void>;
    /** Bumps the attempt counter and returns the new value. */
    incrementAttempts: (userId: UserId) => MaybePromise<number>;
}>;
