import {defineShape, enumShape, exactShape, unionShape} from 'object-shape-tester';
import {MfaFactor} from './mfa-factor.js';

/**
 * Where a session stands on multi-factor authentication.
 *
 * @category MFA
 */
export enum MfaState {
    /** The user owes no second factor. */
    NotRequired = 'not-required',
    /** The first factor passed and a second factor is still owed: the user is not signed in yet. */
    Pending = 'pending',
    /** A second factor was verified. */
    Verified = 'verified',
}

/**
 * Whether a session in each {@link MfaState} is fully signed in. Check this instead of comparing
 * against a single state.
 *
 * @category MFA
 */
export const isMfaSatisfied: Readonly<Record<MfaState, boolean>> = {
    [MfaState.NotRequired]: true,
    [MfaState.Pending]: false,
    [MfaState.Verified]: true,
};

/**
 * Verification data shared by sessions and trusted browsers.
 *
 * @category Internal
 */
export const mfaVerificationFields = {
    factor: enumShape(MfaFactor),
    /** Unix timestamp in milliseconds when the user verified this factor. */
    verifiedAt: 0,
} as const;

/**
 * Shape definition and source of truth for {@link SessionMfa}.
 *
 * @category MFA
 */
export const sessionMfaShape = defineShape(
    unionShape(
        {
            state: exactShape(MfaState.NotRequired),
        },
        {
            state: exactShape(MfaState.Pending),
        },
        {
            state: exactShape(MfaState.Verified),
            ...mfaVerificationFields,
        },
    ),
);

/**
 * A session's multi-factor authentication status, stored in its auth cookie's JWT.
 *
 * @category MFA
 */
export type SessionMfa = typeof sessionMfaShape.runtimeType;
