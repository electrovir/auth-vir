import {assert} from '@augment-vir/assert';
import {describe, it} from '@augment-vir/test';
import {checkValidShape} from 'object-shape-tester';
import {generateNewJwtKeys, parseJwtKeys} from '../jwt/jwt-keys.js';
import {createJwt} from '../jwt/jwt.js';
import {mockJwtParams} from '../jwt/jwt.mock.js';
import {
    PasskeyChallengePurpose,
    passkeyChallengeShape,
    signPasskeyChallengeToken,
    verifyPasskeyChallengeToken,
    type PasskeyChallenge,
} from './passkey-challenge-jwt.js';

const jwtParams = {
    ...mockJwtParams,
    jwtKeys: await parseJwtKeys(await generateNewJwtKeys()),
};

const mockExpected = {
    purpose: PasskeyChallengePurpose.Register,
    userId: 'mock-user-id',
} as const;

const mockChallenge: PasskeyChallenge = {
    ...mockExpected,
    challenge: 'mock-base64url-challenge',
};

describe(verifyPasskeyChallengeToken.name, () => {
    it('requires a registration user and a nonempty challenge', async () => {
        assert.isFalse(
            checkValidShape(
                {
                    challenge: mockChallenge.challenge,
                    purpose: PasskeyChallengePurpose.Register,
                },
                passkeyChallengeShape,
            ),
        );
        await assert.throws(async () => {
            await signPasskeyChallengeToken(
                {
                    ...mockChallenge,
                    challenge: '',
                },
                jwtParams,
            );
        });
    });
    it('reads back the challenge of a signed token', async () => {
        assert.strictEquals(
            await verifyPasskeyChallengeToken({
                token: await signPasskeyChallengeToken(mockChallenge, jwtParams),
                expected: mockExpected,
                jwtParams,
            }),
            mockChallenge.challenge,
        );
    });
    it('only accepts a usernameless challenge when no user is expected', async () => {
        const usernamelessChallenge: PasskeyChallenge = {
            challenge: mockChallenge.challenge,
            purpose: PasskeyChallengePurpose.Authenticate,
        };
        const token = await signPasskeyChallengeToken(usernamelessChallenge, jwtParams);

        assert.deepEquals(
            await Promise.all(
                [
                    undefined,
                    mockExpected.userId,
                ].map(async (userId) => {
                    return await verifyPasskeyChallengeToken({
                        token,
                        expected: {
                            purpose: PasskeyChallengePurpose.Authenticate,
                            userId,
                        },
                        jwtParams,
                    });
                }),
            ),
            [
                mockChallenge.challenge,
                undefined,
            ],
        );
    });
    it('rejects a challenge issued for another user or another purpose', async () => {
        const token = await signPasskeyChallengeToken(mockChallenge, jwtParams);

        assert.deepEquals(
            await Promise.all(
                [
                    {
                        ...mockExpected,
                        userId: 'another-user-id',
                    },
                    {
                        ...mockExpected,
                        purpose: PasskeyChallengePurpose.Authenticate as const,
                    },
                ].map(async (expected) => {
                    return await verifyPasskeyChallengeToken({
                        token,
                        expected,
                        jwtParams,
                    });
                }),
            ),
            [
                undefined,
                undefined,
            ],
        );
    });
    it('rejects a token signed with different keys', async () => {
        assert.isUndefined(
            await verifyPasskeyChallengeToken({
                token: await signPasskeyChallengeToken(mockChallenge, {
                    ...jwtParams,
                    jwtKeys: await parseJwtKeys(await generateNewJwtKeys()),
                }),
                expected: mockExpected,
                jwtParams,
            }),
        );
    });
    it('rejects an expired token', async () => {
        const token = await signPasskeyChallengeToken(mockChallenge, {
            ...jwtParams,
            jwtDuration: {
                minutes: -1,
            },
        });

        assert.isUndefined(
            await verifyPasskeyChallengeToken({
                token,
                expected: mockExpected,
                jwtParams,
            }),
        );
    });
    /**
     * Session JWTs are signed with the same keys and issuer, so the audience is the only thing that
     * keeps a JWT minted for another purpose from being accepted as a challenge token.
     */
    it('rejects challenge data signed for another audience', async () => {
        assert.isUndefined(
            await verifyPasskeyChallengeToken({
                token: await createJwt(mockChallenge, jwtParams),
                expected: mockExpected,
                jwtParams,
            }),
        );
    });
    it('rejects a malformed token', async () => {
        assert.isUndefined(
            await verifyPasskeyChallengeToken({
                token: 'not-a-jwt',
                expected: mockExpected,
                jwtParams,
            }),
        );
    });
});
