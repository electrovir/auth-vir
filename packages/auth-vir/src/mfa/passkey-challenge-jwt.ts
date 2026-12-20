import {type DistributedOmit} from '@augment-vir/common';
import {
    assertValidShape,
    defineShape,
    exactShape,
    nonEmptyStringShape,
    optionalShape,
    unionShape,
} from 'object-shape-tester';
import {createJwt, type CreateJwtParams, type ParseJwtParams} from '../jwt/jwt.js';
import {userIdShape} from '../jwt/user-jwt.js';
import {parseMfaToken} from './parse-mfa-token.js';

/**
 * Challenge tokens are signed with the same keys as session JWTs. A dedicated audience is what
 * stops one from being accepted as the other.
 */
const passkeyChallengeAudience = 'auth-vir-passkey-challenge';

/**
 * Which passkey ceremony a challenge was issued for.
 *
 * @category MFA
 */
export enum PasskeyChallengePurpose {
    Register = 'passkey-register',
    Authenticate = 'passkey-authenticate',
}

/**
 * Shape definition and source of truth for {@link PasskeyChallenge}.
 *
 * @category MFA
 */
export const passkeyChallengeShape = defineShape(
    unionShape(
        {
            challenge: nonEmptyStringShape(),
            purpose: exactShape(PasskeyChallengePurpose.Register),
            userId: userIdShape,
        },
        {
            challenge: nonEmptyStringShape(),
            purpose: exactShape(PasskeyChallengePurpose.Authenticate),
            /** Omitted for usernameless passkey authentication. */
            userId: optionalShape(userIdShape, {
                alsoUndefined: true,
            }),
        },
    ),
);

/**
 * A WebAuthn challenge and the one ceremony it may be used for.
 *
 * @category MFA
 */
export type PasskeyChallenge = typeof passkeyChallengeShape.runtimeType;

/**
 * Creates a signed and encrypted JWT that carries a WebAuthn challenge from the start of a passkey
 * ceremony to its finish (such as in an `HttpOnly` cookie), so no challenge store is needed. Read
 * it back with {@link verifyPasskeyChallengeToken}.
 *
 * The token can be replayed until it expires, so keep `jwtDuration` short.
 *
 * @category MFA
 */
export async function signPasskeyChallengeToken(
    challenge: Readonly<PasskeyChallenge>,
    jwtParams: Readonly<Omit<CreateJwtParams, 'audience'>>,
) {
    assertValidShape(challenge, passkeyChallengeShape);
    return await createJwt(challenge, {
        ...jwtParams,
        audience: passkeyChallengeAudience,
    });
}

/**
 * Reads a token from {@link signPasskeyChallengeToken}.
 *
 * @category MFA
 * @returns The challenge to check the WebAuthn response against. `undefined` if the token is
 *   invalid, expired, or was issued for a different user or purpose.
 */
export async function verifyPasskeyChallengeToken({
    token,
    expected,
    jwtParams,
}: Readonly<{
    token: string;
    /** Pass `userId: undefined` for authentication without a username. */
    expected: Readonly<
        DistributedOmit<PasskeyChallenge, 'challenge'> & {
            userId: PasskeyChallenge['userId'];
        }
    >;
    jwtParams: Readonly<Omit<ParseJwtParams, 'audience'>>;
}>) {
    const passkeyChallenge = await parseMfaToken({
        token,
        jwtParams,
        audience: passkeyChallengeAudience,
        shape: passkeyChallengeShape,
    });

    if (
        !passkeyChallenge ||
        passkeyChallenge.purpose !== expected.purpose ||
        passkeyChallenge.userId !== expected.userId
    ) {
        return undefined;
    }

    return passkeyChallenge.challenge;
}
