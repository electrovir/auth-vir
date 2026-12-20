import {type MaybePromise} from '@augment-vir/common';
import {type UtcIsoString} from 'date-vir';
import {type MfaFactor} from './mfa-factor.js';

/**
 * Types of MFA-relevant events recorded in the audit log.
 *
 * @category MFA
 */
export enum MfaAuditEventType {
    FactorRegistered = 'factor.registered',
    FactorRevoked = 'factor.revoked',
    FactorRenamed = 'factor.renamed',
    LoginAttempt = 'login.attempt',
}

/**
 * Outcome of an MFA-relevant event.
 *
 * @category MFA
 */
export enum MfaAuditOutcome {
    Success = 'success',
    Failure = 'failure',
    RateLimited = 'rate-limited',
}

/**
 * A single MFA-relevant event. Consumers persist these via `MfaAuditStore.log` for audit trails.
 *
 * @category MFA
 */
export type MfaAuditEvent<UserId extends string | number = string | number> = Readonly<{
    type: MfaAuditEventType;
    /** `undefined` when the event happens before the user is resolved (e.g. unknown credential). */
    userId: UserId | undefined;
    factor: MfaFactor | undefined;
    /** Base64url-encoded WebAuthn credential ID. Only present for passkey events. */
    credentialId: string | undefined;
    aaguid: string | undefined;
    /** WebAuthn UV flag from authenticator data. Only present for passkey events. */
    uvFlag: boolean | undefined;
    outcome: MfaAuditOutcome;
    failureReason: string | undefined;
    ip: string | undefined;
    userAgent: string | undefined;
    occurredAt: UtcIsoString;
}>;

/**
 * Persistence interface for the MFA audit log. Consumers implement this against their own storage.
 *
 * @category MFA
 */
export type MfaAuditStore<UserId extends string | number = string | number> = Readonly<{
    /** Appends one event to the audit log. */
    log: (event: Readonly<MfaAuditEvent<UserId>>) => MaybePromise<void>;
}>;
