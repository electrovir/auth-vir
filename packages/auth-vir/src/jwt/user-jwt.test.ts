import {assert} from '@augment-vir/assert';
import {describe, it} from '@augment-vir/test';
import {MfaFactor} from '../mfa/mfa-factor.js';
import {MfaState, type SessionMfa} from '../mfa/session-mfa.js';
import {generateNewJwtKeys, parseJwtKeys} from './jwt-keys.js';
import {createJwt} from './jwt.js';
import {mockJwtParams} from './jwt.mock.js';
import {createUserJwt, parseUserJwt, type JwtUserData} from './user-jwt.js';

describe('user JWT', () => {
    it('creates and parses a user JWT', async () => {
        const jwtKeys = await parseJwtKeys(await generateNewJwtKeys());

        const mockJwt: JwtUserData = {
            csrfToken: 'hi',
            userId: 'something',
        };

        assert.deepEquals(
            (
                await parseUserJwt(
                    await createUserJwt(mockJwt, {
                        ...mockJwtParams,
                        jwtKeys,
                    }),
                    {
                        ...mockJwtParams,
                        jwtKeys,
                    },
                )
            )?.data,
            mockJwt,
        );
    });
    it('keeps the MFA status', async () => {
        const jwtParams = {
            ...mockJwtParams,
            jwtKeys: await parseJwtKeys(await generateNewJwtKeys()),
        };
        const sessionMfaStatuses: SessionMfa[] = [
            {
                state: MfaState.NotRequired,
            },
            {
                state: MfaState.Pending,
            },
            {
                state: MfaState.Verified,
                factor: MfaFactor.Email,
                verifiedAt: 1_700_000_000_000,
            },
        ];

        assert.deepEquals(
            await Promise.all(
                sessionMfaStatuses.map(async (mfa) => {
                    return (
                        await parseUserJwt(
                            await createUserJwt(
                                {
                                    csrfToken: 'hi',
                                    userId: 'something',
                                    mfa,
                                },
                                jwtParams,
                            ),
                            jwtParams,
                        )
                    )?.data.mfa;
                }),
            ),
            sessionMfaStatuses,
        );
    });
    /**
     * A verified status with nothing behind it must not parse: reading it as verified would let a
     * session claim a second factor that it cannot name.
     */
    it('rejects an MFA status that is missing its verification', async () => {
        const jwtParams = {
            ...mockJwtParams,
            jwtKeys: await parseJwtKeys(await generateNewJwtKeys()),
        };

        await assert.throws(
            async () => {
                return parseUserJwt(
                    await createJwt(
                        {
                            csrfToken: 'hi',
                            userId: 'something',
                            mfa: {
                                state: MfaState.Verified,
                            },
                        },
                        jwtParams,
                    ),
                    jwtParams,
                );
            },
            {
                matchMessage: 'wrong data',
            },
        );
    });
    it('encrypts the user JWT', async () => {
        const jwtKeys = await parseJwtKeys(await generateNewJwtKeys());

        const mockJwt: JwtUserData = {
            csrfToken: 'hi',
            userId: 'something',
        };

        const jwt = await createUserJwt(mockJwt, {
            ...mockJwtParams,
            jwtKeys,
        });

        assert.isString(jwt);
        assert.lacksValue(jwt, 'something');
    });
    it('rejects invalid JWT data', async () => {
        const jwtKeys = await parseJwtKeys(await generateNewJwtKeys());

        const jwt = await createJwt(
            {
                not: 'user data',
            },
            {
                ...mockJwtParams,
                jwtKeys,
            },
        );

        await assert.throws(
            () => {
                return parseUserJwt(jwt, {
                    ...mockJwtParams,
                    jwtKeys,
                });
            },
            {
                matchMessage: 'wrong data',
            },
        );
    });
});
