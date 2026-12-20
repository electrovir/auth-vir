import {defineShape} from 'object-shape-tester';
import {createJwt, type CreateJwtParams, type ParseJwtParams} from '../jwt/jwt.js';
import {userIdShape} from '../jwt/user-jwt.js';
import {parseMfaToken} from './parse-mfa-token.js';
import {MfaState, mfaVerificationFields, type SessionMfa} from './session-mfa.js';

/**
 * Trust tokens are signed with the same keys as session JWTs. A dedicated audience is what stops
 * one from being accepted as the other.
 */
const mfaTrustAudience = 'auth-vir-mfa-trust';

/**
 * Shape definition and source of truth for {@link MfaTrust}.
 *
 * @category MFA
 */
export const mfaTrustShape = defineShape({
    /** The only user this trust skips the second factor for. */
    userId: userIdShape,
    ...mfaVerificationFields,
});

/**
 * A record that a user verified a second factor in this browser, so a later login there can skip
 * the second factor.
 *
 * @category MFA
 */
export type MfaTrust = typeof mfaTrustShape.runtimeType;

/**
 * Creates the signed and encrypted JWT stored in the MFA trust cookie. Read it back with
 * {@link verifyMfaTrustToken}.
 *
 * @category MFA
 */
export async function signMfaTrustToken(
    trust: Readonly<MfaTrust>,
    /** `jwtDuration` is how long the browser stays trusted. */
    jwtParams: Readonly<Omit<CreateJwtParams, 'audience'>>,
) {
    return await createJwt(trust, {
        ...jwtParams,
        audience: mfaTrustAudience,
    });
}

/**
 * Reads a token from {@link signMfaTrustToken}.
 *
 * @category MFA
 * @returns The verified session MFA status to log `expectedUserId` in with, keeping the original
 *   verification time. `undefined` if the token is invalid, expired, or was issued to another
 *   user.
 */
export async function verifyMfaTrustToken({
    token,
    expectedUserId,
    jwtParams,
}: Readonly<{
    token: string;
    expectedUserId: string | number;
    jwtParams: Readonly<Omit<ParseJwtParams, 'audience'>>;
}>) {
    const trust = await parseMfaToken({
        token,
        jwtParams,
        audience: mfaTrustAudience,
        shape: mfaTrustShape,
    });

    if (!trust || trust.userId !== expectedUserId) {
        return undefined;
    }

    return {
        state: MfaState.Verified,
        factor: trust.factor,
        verifiedAt: trust.verifiedAt,
    } satisfies SessionMfa;
}
