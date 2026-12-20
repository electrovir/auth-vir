import {assert} from '@augment-vir/assert';
import {describe, it} from '@augment-vir/test';
import {generateNewJwtKeys, parseJwtKeys} from '../jwt/jwt-keys.js';
import {createJwt} from '../jwt/jwt.js';
import {mockJwtParams} from '../jwt/jwt.mock.js';
import {MfaFactor} from './mfa-factor.js';
import {signMfaTrustToken, verifyMfaTrustToken, type MfaTrust} from './mfa-trust-token.js';
import {MfaState} from './session-mfa.js';

const jwtParams = {
    ...mockJwtParams,
    jwtKeys: await parseJwtKeys(await generateNewJwtKeys()),
};

const mockTrust: MfaTrust = {
    userId: 'mock-user-id',
    factor: MfaFactor.Passkey,
    verifiedAt: 1_700_000_000_000,
};

describe(verifyMfaTrustToken.name, () => {
    it('reads back a signed trust as a verified session MFA status', async () => {
        assert.deepEquals(
            await verifyMfaTrustToken({
                token: await signMfaTrustToken(mockTrust, jwtParams),
                expectedUserId: mockTrust.userId,
                jwtParams,
            }),
            {
                state: MfaState.Verified,
                factor: mockTrust.factor,
                verifiedAt: mockTrust.verifiedAt,
            },
        );
    });
    it('supports numeric user ids', async () => {
        assert.isDefined(
            await verifyMfaTrustToken({
                token: await signMfaTrustToken(
                    {
                        ...mockTrust,
                        userId: 42,
                    },
                    jwtParams,
                ),
                expectedUserId: 42,
                jwtParams,
            }),
        );
    });
    it('rejects a trust issued to another user', async () => {
        assert.isUndefined(
            await verifyMfaTrustToken({
                token: await signMfaTrustToken(mockTrust, jwtParams),
                expectedUserId: 'another-user-id',
                jwtParams,
            }),
        );
    });
    it('rejects a token signed with different keys', async () => {
        assert.isUndefined(
            await verifyMfaTrustToken({
                token: await signMfaTrustToken(mockTrust, {
                    ...jwtParams,
                    jwtKeys: await parseJwtKeys(await generateNewJwtKeys()),
                }),
                expectedUserId: mockTrust.userId,
                jwtParams,
            }),
        );
    });
    it('rejects an expired token', async () => {
        const token = await signMfaTrustToken(mockTrust, {
            ...jwtParams,
            jwtDuration: {
                minutes: -1,
            },
        });

        assert.isUndefined(
            await verifyMfaTrustToken({
                token,
                expectedUserId: mockTrust.userId,
                jwtParams,
            }),
        );
    });
    /**
     * Session JWTs are signed with the same keys and issuer, so the audience is the only thing that
     * keeps a JWT minted for another purpose from being accepted as a trust token.
     */
    it('rejects trust data signed for another audience', async () => {
        assert.isUndefined(
            await verifyMfaTrustToken({
                token: await createJwt(mockTrust, jwtParams),
                expectedUserId: mockTrust.userId,
                jwtParams,
            }),
        );
    });
    it('rejects a JWT that holds no trust data', async () => {
        const token = await signMfaTrustToken(
            {
                userId: mockTrust.userId,
            } satisfies Partial<MfaTrust> as MfaTrust,
            jwtParams,
        );

        assert.isUndefined(
            await verifyMfaTrustToken({
                token,
                expectedUserId: mockTrust.userId,
                jwtParams,
            }),
        );
    });
    it('rejects a malformed token', async () => {
        assert.isUndefined(
            await verifyMfaTrustToken({
                token: 'not-a-jwt',
                expectedUserId: mockTrust.userId,
                jwtParams,
            }),
        );
    });
});
