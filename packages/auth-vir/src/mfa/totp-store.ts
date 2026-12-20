import {type MaybePromise} from '@augment-vir/common';

/**
 * A TOTP secret encrypted by the consumer. The consumer holds the encryption key.
 *
 * @category MFA
 */
export type EncryptedSecret = Readonly<{
    ciphertext: string;
    iv: string;
    /** Allows key rotation. The consumer maps the version back to the active key. */
    keyVersion: number;
}>;

/**
 * Persistence interface for a user's TOTP secret. At most one secret per user.
 *
 * @category MFA
 */
export type TotpStore<UserId extends string | number = string | number> = Readonly<{
    /** `undefined` when the user has no TOTP secret. */
    getSecret: (userId: UserId) => MaybePromise<EncryptedSecret | undefined>;
    /** Replaces the user's secret, if they have one. */
    setSecret: (userId: UserId, secret: Readonly<EncryptedSecret>) => MaybePromise<void>;
    /** Removes the user's secret. */
    clear: (userId: UserId) => MaybePromise<void>;
}>;
