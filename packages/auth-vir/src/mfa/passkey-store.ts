import {type MaybePromise} from '@augment-vir/common';
import {type UtcIsoString} from 'date-vir';

/**
 * WebAuthn `AuthenticatorTransport` values per the W3C spec.
 *
 * @category MFA
 */
export enum PasskeyTransport {
    Usb = 'usb',
    Nfc = 'nfc',
    Ble = 'ble',
    Internal = 'internal',
    Hybrid = 'hybrid',
    SmartCard = 'smart-card',
}

/**
 * A passkey credential as persisted by the consumer.
 *
 * @category MFA
 */
export type StoredPasskey<UserId extends string | number = string | number> = Readonly<{
    /** Base64url-encoded WebAuthn credential ID. */
    credentialId: string;
    userId: UserId;
    /** Base64url-encoded COSE public key. */
    publicKey: string;
    signCount: number;
    transports: ReadonlyArray<PasskeyTransport>;
    aaguid: string;
    /** User-supplied label so they can identify which device this passkey came from. */
    label: string;
    createdAt: UtcIsoString;
    /** `undefined` until first use. */
    lastUsedAt: UtcIsoString | undefined;
}>;

/**
 * A new passkey produced by a successful registration ceremony, ready to be persisted via
 * `PasskeyStore.add`. `createdAt` and `lastUsedAt` are managed by the store.
 *
 * @category MFA
 */
export type NewPasskey<UserId extends string | number = string | number> = Omit<
    StoredPasskey<UserId>,
    'createdAt' | 'lastUsedAt'
>;

/**
 * Persistence interface for passkey credentials. Consumers implement this against their own
 * database.
 *
 * Use `signPasskeyChallengeToken` and `verifyPasskeyChallengeToken` to carry challenges in a signed
 * JWT without storing them here.
 *
 * @category MFA
 */
export type PasskeyStore<UserId extends string | number = string | number> = Readonly<{
    /** Every passkey the user has registered. Empty when they have none. */
    listForUser: (userId: UserId) => MaybePromise<ReadonlyArray<StoredPasskey<UserId>>>;
    /** `undefined` when no stored passkey has that credential ID. */
    getByCredentialId: (credentialId: string) => MaybePromise<StoredPasskey<UserId> | undefined>;
    /** Persists a passkey from a successful registration ceremony. */
    add: (passkey: Readonly<NewPasskey<UserId>>) => MaybePromise<void>;
    /** Stores the signature counter the authenticator reported on its latest use. */
    updateSignCount: (credentialId: string, newCount: number) => MaybePromise<void>;
    /** Records when the passkey last authenticated. */
    updateLastUsed: (credentialId: string, lastUsedAt: UtcIsoString) => MaybePromise<void>;
    /** Changes the passkey's user-supplied label. */
    rename: (
        params: Readonly<Pick<StoredPasskey<UserId>, 'credentialId' | 'label'>>,
    ) => MaybePromise<void>;
    /** Removes the passkey so that it can no longer authenticate. */
    revoke: (credentialId: string) => MaybePromise<void>;
}>;
