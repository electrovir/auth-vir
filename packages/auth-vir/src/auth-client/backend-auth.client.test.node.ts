import {assert, assertWrap, check} from '@augment-vir/assert';
import {
    type AnyObject,
    type EmptyObject,
    ensureArray,
    filterMap,
    mapObjectValues,
    type PartialWithUndefined,
    removeDuplicates,
    safeMatch,
    type SelectFrom,
    wait,
} from '@augment-vir/common';
import {describe, it, type UniversalTestContext} from '@augment-vir/test';
import {calculateRelativeDate, getNowInUtcTimezone, toTimestamp} from 'date-vir';
import {type IncomingHttpHeaders, type OutgoingHttpHeaders} from 'node:http';
import {
    createPrismaClient,
    type PrismaAddModelData,
    prismaApi,
    PrismaDatabaseEngine,
} from 'prisma-vir';
import {AuthCookie, extractCookieJwt, generateAuthCookie, generateCsrfCookie} from '../cookie.js';
import {type CsrfHeaderNameOption, resolveCsrfHeaderName} from '../csrf-token.js';
import {testPrismaConfigFilePath} from '../file-paths.mock.js';
import {type Prisma, PrismaClient, type User} from '../generated/client.js';
import {type UserId} from '../generated/models.js';
import {AuthHeaderName} from '../headers.js';
import {generateNewJwtKeys} from '../jwt/jwt-keys.js';
import {toJwtTimestamp} from '../jwt/jwt.js';
import {MfaFactor} from '../mfa/mfa-factor.js';
import {type MfaTrust, signMfaTrustToken} from '../mfa/mfa-trust-token.js';
import {MfaState, type SessionMfa} from '../mfa/session-mfa.js';
import {BackendAuthClient, type BackendAuthClientConfig} from './backend-auth.client.js';

const testCsrfOption: CsrfHeaderNameOption = {
    csrfHeaderPrefix: 'test',
};
const testCsrfHeaderName = resolveCsrfHeaderName(testCsrfOption);

function setCookieHeaderToRegularCookieHeader(headers: Readonly<OutgoingHttpHeaders>): string {
    const setCookies = headers['set-cookie'] || [];

    /** Only keep the first "key=value", the cookie value. */
    return filterMap(
        ensureArray(setCookies),
        (cookie) => cookie.split(';')[0]?.trim(),
        check.isTruthy,
    ).join('; ');
}

/**
 * In production, the browser reads the CSRF cookie from `document.cookie`. In Node.js tests there
 * is no browser, so we parse it out of the Set-Cookie headers manually.
 */
function extractCsrfTokenFromSetCookies(headers: Readonly<OutgoingHttpHeaders>): string {
    const setCookies = ensureArray(headers['set-cookie'] || []);
    const csrfCookie = assertWrap.isTruthy(
        setCookies.find((cookie) => cookie.startsWith(AuthCookie.Csrf)),
        'Missing CSRF Set-Cookie.',
    );
    return assertWrap.isTruthy(csrfCookie.split(';')[0]?.split('=')[1]);
}

/** The request headers a browser sends after receiving the given login response headers. */
function toRequestHeaders(responseHeaders: Readonly<OutgoingHttpHeaders>): IncomingHttpHeaders {
    return {
        [testCsrfHeaderName]: extractCsrfTokenFromSetCookies(responseHeaders),
        cookie: setCookieHeaderToRegularCookieHeader(responseHeaders),
    };
}

function findSetCookies(headers: Readonly<OutgoingHttpHeaders>, cookieName: string) {
    return ensureArray(headers['set-cookie'] || []).filter((cookie) => {
        return cookie.startsWith(`${cookieName}=`);
    });
}

const notRequiredMfa = {
    state: MfaState.NotRequired,
} as const satisfies SessionMfa;
function loginParams(userId: UserId, mfa?: Readonly<SessionMfa> | undefined) {
    return {
        requestHeaders: {},
        userId,
        mfa,
    };
}

const pendingMfa = {
    state: MfaState.Pending,
} as const satisfies SessionMfa;
const staleVerifiedMfa = {
    state: MfaState.Verified,
    factor: MfaFactor.Passkey,
    verifiedAt: 1_700_000_000_000,
} as const satisfies SessionMfa;

/** The unique, sorted set of `Domain` values across every `Set-Cookie` in the given headers. */
function extractSetCookieDomains(headers: Readonly<OutgoingHttpHeaders>): string[] {
    return removeDuplicates(
        filterMap(
            ensureArray(headers['set-cookie'] || []),
            (cookie) => safeMatch(cookie, /Domain=([^;]+)/)[1],
            check.isTruthy,
        ),
    ).sort();
}

const defaultMockSeedData = {
    User: [
        {
            name: 'fake user 1',
        },
    ],
};

const twoUserSeedData = {
    User: [
        ...defaultMockSeedData.User,
        {
            name: 'fake user 2',
        },
    ],
};

async function setupBackendAuthClientTest<AssumedUserParams extends AnyObject = EmptyObject>({
    testContext,
    seedDataOverride,
    authClientConfigOverrides = {},
}: {
    testContext: UniversalTestContext;
    seedDataOverride?: PrismaAddModelData<PrismaClient, Prisma.TypeMap> | undefined;
    authClientConfigOverrides?: Partial<
        BackendAuthClientConfig<SelectFrom<User, {id: true; name: true}>, UserId, AssumedUserParams>
    >;
}) {
    const {prismaClient, adapter} = await createPrismaClient(
        PrismaDatabaseEngine.Postgres,
        PrismaClient,
        {
            configPath: testPrismaConfigFilePath,
            connection: {
                dev: {
                    resetDatabase: true,
                    test: testContext,
                },
            },
        },
    );

    assert.hasKey(adapter, 'pgliteClient');

    await prismaApi.client.addData({
        data: seedDataOverride || defaultMockSeedData,
        prismaClient,
    });

    const mockUser =
        (await prismaClient.user.findFirst({
            select: {
                id: true,
                name: true,
            },
        })) || undefined;

    const jwtKeys = await generateNewJwtKeys();

    const backendAuthClient = new BackendAuthClient<
        SelectFrom<User, {id: true; name: true}>,
        UserId,
        AssumedUserParams
    >({
        csrf: testCsrfOption,
        getJwtKeys() {
            return jwtKeys;
        },
        async getUserFromDatabase({userId}) {
            return await prismaClient.user.findFirst({
                where: {
                    id: userId,
                },
                select: {
                    id: true,
                    name: true,
                },
            });
        },
        serviceOrigin: 'localhost',
        isDev: true,
        ...authClientConfigOverrides,
    });

    return {
        prismaClient,
        adapter,
        backendAuthClient,
        mockUser,
    };
}

const sessionTestKeys = await generateNewJwtKeys();
const sessionTestConfig = {
    csrf: testCsrfOption,
    serviceOrigin: 'https://example.test',
    isDev: false,
    getJwtKeys() {
        return sessionTestKeys;
    },
};

describe(BackendAuthClient.name, () => {
    it('rejects an incomplete MFA verification from an untyped caller', async () => {
        const client = new BackendAuthClient({
            ...sessionTestConfig,
            getUserFromDatabase({userId}) {
                return {
                    id: userId,
                };
            },
        });

        await assert.throws(
            async () => {
                await client.createLoginHeaders({
                    requestHeaders: {},
                    userId: 1,
                    mfa: {
                        state: MfaState.Verified,
                    } satisfies Partial<SessionMfa> as SessionMfa,
                });
            },
            {
                matchMessage: 'MFA',
            },
        );
        const pending = await client.createLoginHeaders({
            userId: 1,
            requestHeaders: {},
            mfa: pendingMfa,
        });
        await assert.throws(
            async () => {
                type Verification = Parameters<typeof client.markMfaVerified>[0];
                await client.markMfaVerified({
                    requestHeaders: toRequestHeaders(pending),
                    verifiedUserId: 1,
                } satisfies Omit<Verification, 'factor'> as Verification);
            },
            {
                matchMessage: 'MFA',
            },
        );
    });

    [
        {
            userSessionIdleTimeout: {
                minutes: 3,
            },
            expected: {
                seconds: 120,
            },
        },
        {
            userSessionIdleTimeout: {
                minutes: 1,
            },
            expected: {
                seconds: 60,
            },
        },
    ].forEach(({userSessionIdleTimeout, expected}) => {
        it(`caps the pending cookie and JWT at ${expected.seconds} seconds`, async () => {
            const client = new BackendAuthClient({
                ...sessionTestConfig,
                pendingMfaDuration: {
                    minutes: 2,
                },
                userSessionIdleTimeout,
                getUserFromDatabase() {
                    return undefined;
                },
            });
            const before = getNowInUtcTimezone();
            const pending = await client.createLoginHeaders({
                userId: 1,
                requestHeaders: {},
                mfa: pendingMfa,
            });
            const after = getNowInUtcTimezone();
            const jwt = assertWrap.isDefined(
                await extractCookieJwt({
                    rawCookie: setCookieHeaderToRegularCookieHeader(pending),
                    jwtParams: await client.getJwtParams(),
                    cookieName: AuthCookie.Auth,
                    isDev: sessionTestConfig.isDev,
                }),
            );
            assert.hasValue(
                assertWrap.isDefined(findSetCookies(pending, '__Host-auth')[0]),
                `MAX-AGE=${expected.seconds};`,
            );
            const expiration = toJwtTimestamp(jwt.jwtExpiration);
            assert.isAtLeast(expiration, toJwtTimestamp(calculateRelativeDate(before, expected)));
            assert.isAtMost(expiration, toJwtTimestamp(calculateRelativeDate(after, expected)));
        });
    });

    it('checks session revocation before issuing MFA trust, including for user zero', async () => {
        const config = {
            ...sessionTestConfig,
            mfaTrustDuration: {
                days: 1,
            },
            userSessionIdleTimeout: {
                days: 3,
            },
            pendingMfaDuration: {
                minutes: 2,
            },
        };
        const client = new BackendAuthClient({
            ...config,
            getUserFromDatabase({userId, sessionStartedAt}) {
                return {
                    id: userId,
                    sessionStartedAt,
                };
            },
        });
        const pending = await client.createLoginHeaders({
            userId: 0,
            requestHeaders: {},
            mfa: pendingMfa,
        });
        const requestHeaders = toRequestHeaders(pending);
        assert.hasValue(
            assertWrap.isDefined(findSetCookies(pending, '__Host-auth')[0]),
            'MAX-AGE=120',
        );
        const session = assertWrap.isDefined(
            await client.getSecureUser({
                requestHeaders,
                allowPendingMfa: true,
                isSignUpCookie: false,
                allowUserAuthRefresh: false,
            }),
        );
        assert.strictEquals(session.user.sessionStartedAt, session.cookieSession.sessionStartedAt);
        const revoked = new BackendAuthClient({
            ...config,
            getUserFromDatabase({sessionStartedAt}) {
                assert.strictEquals(sessionStartedAt, session.cookieSession.sessionStartedAt);
                return undefined;
            },
        });
        const verify = {
            requestHeaders,
            verifiedUserId: 0,
            factor: MfaFactor.Totp,
            trustDevice: true,
        };
        const verified = assertWrap.isDefined(await client.markMfaVerified(verify));
        assert.hasValue(
            assertWrap.isDefined(findSetCookies(verified, '__Host-auth')[0]),
            'MAX-AGE=259200',
        );
        assert.isUndefined(await revoked.markMfaVerified(verify));
    });

    it('gets a secure user without requiring a second factor when mfa is omitted', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const cookieHeaders = await backendAuthClient.createLoginHeaders({
                userId: mockUser.id,
                requestHeaders: {},
                isSignUpCookie: false,
            });

            const requestHeaders = toRequestHeaders(cookieHeaders);

            const userResult = await backendAuthClient.getSecureUser({
                requestHeaders,
                isSignUpCookie: false,
                allowUserAuthRefresh: true,
            });
            assert.isDefined(userResult, 'No user result');

            const setCookies = ensureArray(userResult.responseHeaders['set-cookie'] || []);
            assert.isLengthExactly(
                setCookies,
                1,
                'should only have the CSRF cookie, no auth refresh',
            );
            assert.isTrue(
                assertWrap.isDefined(setCookies[0]).startsWith(`${AuthCookie.Csrf}=`),
                'the only set-cookie should be the CSRF cookie',
            );
            assert.deepEquals(userResult.user, mockUser);
            assert.tsType(userResult.user).equals<{
                id: UserId;
                name: string;
            }>();
            assert.strictEquals(userResult.cookieSession.userId, mockUser.id);
            assert.deepEquals(userResult.cookieSession.mfa, notRequiredMfa);
            assert.isNumber(userResult.cookieSession.sessionStartedAt);
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('reads and clears the __Host- cookies it sets outside of dev', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    isDev: false,
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const loginHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id),
            );
            const userResult = await backendAuthClient.getSecureUser({
                requestHeaders: toRequestHeaders(loginHeaders),
                isSignUpCookie: false,
                allowUserAuthRefresh: false,
            });
            const logoutHeaders = await backendAuthClient.createLogoutHeaders({
                allCookies: true,
                requestHeaders: {},
            });

            function extractSetCookieNames(headers: Readonly<OutgoingHttpHeaders>) {
                return removeDuplicates(
                    ensureArray(headers['set-cookie'] || []).map((cookie) => cookie.split('=')[0]),
                ).toSorted();
            }

            assert.deepEquals(
                {
                    user: userResult?.user,
                    loginCookieNames: extractSetCookieNames(loginHeaders),
                    logoutCookieNames: extractSetCookieNames(logoutHeaders),
                },
                {
                    user: mockUser,
                    loginCookieNames: [
                        '__Host-auth',
                        AuthCookie.Csrf,
                    ],
                    logoutCookieNames: [
                        '__Host-auth',
                        '__Host-sign-up',
                        AuthCookie.Csrf,
                    ],
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('starts a new session on login when startNewSession is set', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        async function readSession(loginHeaders: Readonly<OutgoingHttpHeaders>) {
            const csrfToken = extractCsrfTokenFromSetCookies(loginHeaders);
            const userResult = await backendAuthClient.getSecureUser({
                requestHeaders: {
                    [testCsrfHeaderName]: csrfToken,
                    cookie: setCookieHeaderToRegularCookieHeader(loginHeaders),
                },
                isSignUpCookie: false,
                allowUserAuthRefresh: false,
            });

            return {
                csrfToken,
                sessionStartedAt: assertWrap.isDefined(userResult).cookieSession.sessionStartedAt,
            };
        }

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const firstLoginHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id),
            );
            const firstSession = await readSession(firstLoginHeaders);
            const existingSessionHeaders: IncomingHttpHeaders = {
                [testCsrfHeaderName]: firstSession.csrfToken,
                cookie: setCookieHeaderToRegularCookieHeader(firstLoginHeaders),
            };

            await wait({
                milliseconds: 5,
            });

            const reusedSession = await readSession(
                await backendAuthClient.createLoginHeaders({
                    ...loginParams(mockUser.id),
                    requestHeaders: existingSessionHeaders,
                }),
            );
            const newSession = await readSession(
                await backendAuthClient.createLoginHeaders({
                    ...loginParams(mockUser.id),
                    requestHeaders: existingSessionHeaders,
                    startNewSession: true,
                }),
            );

            assert.deepEquals(reusedSession, firstSession);
            assert.notStrictEquals(newSession.csrfToken, firstSession.csrfToken);
            assert.isAbove(newSession.sessionStartedAt, firstSession.sessionStartedAt);
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('attaches extra cookies on login, secure user, MFA verification, and logout', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    createExtraCookies({session, isSignUpCookie}) {
                        if (isSignUpCookie) {
                            return undefined;
                        }
                        return session ? `extra=${session.user.name}` : 'extra=; Max-Age=0';
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const loginHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id),
            );

            const userResult = await backendAuthClient.getSecureUser({
                requestHeaders: toRequestHeaders(loginHeaders),
                isSignUpCookie: false,
                allowUserAuthRefresh: false,
            });
            assert.isDefined(userResult, 'No user result');

            const pendingMfaHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id, pendingMfa),
            );
            const mfaVerifiedHeaders = await backendAuthClient.markMfaVerified({
                verifiedUserId: mockUser.id,
                requestHeaders: toRequestHeaders(pendingMfaHeaders),
                factor: MfaFactor.Totp,
            });
            assert.isDefined(mfaVerifiedHeaders, 'markMfaVerified returned undefined');

            const signUpLoginHeaders = await backendAuthClient.createLoginHeaders({
                ...loginParams(mockUser.id),
                isSignUpCookie: true,
            });

            const logoutHeaders = await backendAuthClient.createLogoutHeaders({
                allCookies: true,
                requestHeaders: {},
            });

            assert.deepEquals(
                [
                    loginHeaders,
                    userResult.responseHeaders,
                    pendingMfaHeaders,
                    mfaVerifiedHeaders,
                    signUpLoginHeaders,
                    logoutHeaders,
                ].map((headers) => {
                    return findSetCookies(headers, 'extra');
                }),
                [
                    [
                        'extra=fake user 1',
                    ],
                    [
                        'extra=fake user 1',
                    ],
                    [
                        'extra=; Max-Age=0',
                    ],
                    [
                        'extra=fake user 1',
                    ],
                    [],
                    [
                        'extra=; Max-Age=0',
                    ],
                ],
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('gets an insecure user', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const cookieHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id),
            );

            /** Intentionally without the CSRF token header. */
            const requestHeaders: IncomingHttpHeaders = {
                cookie: setCookieHeaderToRegularCookieHeader(cookieHeaders),
            };

            const secureUserResult = await backendAuthClient.getSecureUser({
                requestHeaders,
                isSignUpCookie: false,
                allowUserAuthRefresh: true,
            });
            assert.isUndefined(
                secureUserResult,
                'Without a CSRF token, the secure user should fail.',
            );

            // eslint-disable-next-line @typescript-eslint/no-deprecated
            const insecureUserResult = await backendAuthClient.getInsecureUser({
                requestHeaders,
                allowUserAuthRefresh: true,
            });
            assert.isDefined(insecureUserResult, 'No insecure user result.');

            assert.deepEquals(insecureUserResult.user, mockUser);
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('clears cookies on the origin generateServiceOrigin resolved', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    serviceOrigin: 'https://not-the-browsers-host.example.com',
                    generateServiceOrigin({requestHeaders}) {
                        return requestHeaders.origin;
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const requestHeaders: IncomingHttpHeaders = {
                origin: 'https://the-browsers-host.example.com',
            };

            const loginHeaders = await backendAuthClient.createLoginHeaders({
                ...loginParams(mockUser.id),
                requestHeaders,
            });
            const logoutHeaders = await backendAuthClient.createLogoutHeaders({
                allCookies: true,
                requestHeaders,
            });

            /**
             * A cookie is only cleared when the clearing `set-cookie` carries the same `Domain` the
             * cookie was set on, so logout must resolve the exact origin login did.
             */
            const loginDomains = extractSetCookieDomains(loginHeaders);
            assert.deepEquals(loginDomains, ['the-browsers-host.example.com']);
            assert.deepEquals(extractSetCookieDomains(logoutHeaders), loginDomains);
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('falls back to the configured serviceOrigin when generateServiceOrigin returns nothing', async (testContext) => {
        const {backendAuthClient, prismaClient, adapter} = await setupBackendAuthClientTest({
            testContext,
            authClientConfigOverrides: {
                serviceOrigin: 'https://the-clients-configured-origin.example.com',
                generateServiceOrigin() {
                    return undefined;
                },
            },
        });

        try {
            const logoutHeaders = await backendAuthClient.createLogoutHeaders({
                allCookies: true,
                requestHeaders: {},
            });

            assert.deepEquals(extractSetCookieDomains(logoutHeaders), [
                'the-clients-configured-origin.example.com',
            ]);
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('fails after session timeout', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    userSessionIdleTimeout: {
                        seconds: 5,
                    },
                    sessionRefreshStartTime: {
                        seconds: 0,
                    },
                    allowedClockSkew: {
                        seconds: 0,
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const cookieHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id),
            );

            const requestHeaders = toRequestHeaders(cookieHeaders);

            const userResult = await backendAuthClient.getSecureUser({
                requestHeaders,
                isSignUpCookie: false,
                allowUserAuthRefresh: true,
            });
            assert.isDefined(userResult, 'No user result');

            assert.deepEquals(userResult.user, mockUser);
            assert.isNotEmpty(userResult.responseHeaders, 'cookie refresh headers should be set');

            await wait({
                seconds: 8,
            });

            assert.isUndefined(
                await backendAuthClient.getSecureUser({
                    requestHeaders,
                    isSignUpCookie: false,
                    allowUserAuthRefresh: true,
                }),
                'User session should have timed out.',
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('keeps the MFA status when refreshing a session', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    sessionRefreshStartTime: {
                        seconds: 0,
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const loginHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id, staleVerifiedMfa),
            );

            await wait({
                milliseconds: 5,
            });

            const secureUserResult = await backendAuthClient.getSecureUser({
                requestHeaders: toRequestHeaders(loginHeaders),
                isSignUpCookie: false,
                allowUserAuthRefresh: true,
            });
            // eslint-disable-next-line @typescript-eslint/no-deprecated
            const insecureUserResult = await backendAuthClient.getInsecureUser({
                requestHeaders: {
                    cookie: setCookieHeaderToRegularCookieHeader(loginHeaders),
                },
                allowUserAuthRefresh: true,
            });

            assert.deepEquals(
                await Promise.all(
                    [
                        secureUserResult,
                        insecureUserResult,
                    ].map(async (userResult) => {
                        const refreshHeaders = assertWrap.isDefined(userResult).responseHeaders;
                        assert.isLengthExactly(findSetCookies(refreshHeaders, AuthCookie.Csrf), 1);

                        return {
                            isRefreshed: findSetCookies(refreshHeaders, AuthCookie.Auth).length > 0,
                            mfa: (
                                await backendAuthClient.getSecureUser({
                                    requestHeaders: toRequestHeaders(refreshHeaders),
                                    isSignUpCookie: false,
                                    allowUserAuthRefresh: false,
                                })
                            )?.cookieSession.mfa,
                        };
                    }),
                ),
                [
                    {
                        isRefreshed: true,
                        mfa: staleVerifiedMfa,
                    },
                    {
                        isRefreshed: true,
                        mfa: staleVerifiedMfa,
                    },
                ],
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('never signs in a session that still owes a second factor', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const requestHeaders = toRequestHeaders(
                await backendAuthClient.createLoginHeaders(loginParams(mockUser.id, pendingMfa)),
            );

            assert.deepEquals(
                {
                    secureUser: await backendAuthClient.getSecureUser({
                        requestHeaders,
                        isSignUpCookie: false,
                        allowUserAuthRefresh: true,
                    }),
                    // eslint-disable-next-line @typescript-eslint/no-deprecated
                    insecureUser: await backendAuthClient.getInsecureUser({
                        requestHeaders,
                        allowUserAuthRefresh: true,
                    }),
                    insecureOrSecureUser: await backendAuthClient.getInsecureOrSecureUser({
                        requestHeaders,
                        isSignUpCookie: false,
                        allowUserAuthRefresh: true,
                    }),
                    freshMfaUser: await backendAuthClient.requireFreshMfa({
                        requestHeaders,
                        isSignUpCookie: false,
                        allowUserAuthRefresh: true,
                        maxAge: {
                            days: 1,
                        },
                    }),
                },
                {
                    secureUser: undefined,
                    insecureUser: undefined,
                    insecureOrSecureUser: {},
                    freshMfaUser: undefined,
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('lets the app clear extra cookies without refreshing a pending session or assuming a user', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                seedDataOverride: twoUserSeedData,
                authClientConfigOverrides: {
                    sessionRefreshStartTime: {
                        seconds: 0,
                    },
                    assumeUser: {
                        canAssumeUser() {
                            return true;
                        },
                        parseAssumedUserHeaderValue(assumedUserId) {
                            return {
                                assumedUserParams: {},
                                userId: assumedUserId satisfies string as UserId,
                            };
                        },
                    },
                    createExtraCookies({session}) {
                        return session ? `extra=${session.user.name}` : 'extra=; Max-Age=0';
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const assumedUser = await prismaClient.user.findFirstOrThrow({
                where: {
                    id: {
                        not: mockUser.id,
                    },
                },
                select: {
                    id: true,
                    name: true,
                },
            });

            async function readSession(responseHeaders: Readonly<OutgoingHttpHeaders>) {
                await wait({
                    milliseconds: 5,
                });

                const userResult = assertWrap.isDefined(
                    await backendAuthClient.getSecureUser({
                        requestHeaders: {
                            ...toRequestHeaders(responseHeaders),
                            [AuthHeaderName.AssumedUser]: assumedUser.id,
                        },
                        isSignUpCookie: false,
                        allowUserAuthRefresh: true,
                        allowPendingMfa: true,
                    }),
                );

                return {
                    user: userResult.user,
                    isAssumed: userResult.isAssumed,
                    mfaState: userResult.cookieSession.mfa.state,
                    isRefreshed:
                        findSetCookies(userResult.responseHeaders, AuthCookie.Auth).length > 0,
                    extraCookies: findSetCookies(userResult.responseHeaders, 'extra'),
                };
            }

            const pendingLoginHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id, pendingMfa),
            );
            assert.isUndefined(
                await backendAuthClient.markMfaVerified({
                    requestHeaders: toRequestHeaders(pendingLoginHeaders),
                    verifiedUserId: assumedUser.id,
                    factor: MfaFactor.Totp,
                }),
            );
            const verifiedHeaders = assertWrap.isDefined(
                await backendAuthClient.markMfaVerified({
                    verifiedUserId: mockUser.id,
                    requestHeaders: toRequestHeaders(pendingLoginHeaders),
                    factor: MfaFactor.Totp,
                }),
            );

            assert.isUndefined(
                await backendAuthClient.requireFreshMfa({
                    requestHeaders: {
                        ...toRequestHeaders(verifiedHeaders),
                        [AuthHeaderName.AssumedUser]: assumedUser.id,
                    },
                    isSignUpCookie: false,
                    allowUserAuthRefresh: false,
                    maxAge: {
                        minutes: 1,
                    },
                }),
            );
            const switched = await backendAuthClient.createLoginHeaders({
                ...loginParams(assumedUser.id),
                requestHeaders: toRequestHeaders(verifiedHeaders),
            });
            assert.notStrictEquals(
                extractCsrfTokenFromSetCookies(switched),
                extractCsrfTokenFromSetCookies(verifiedHeaders),
            );

            assert.deepEquals(
                [
                    await readSession(pendingLoginHeaders),
                    await readSession(verifiedHeaders),
                ],
                [
                    {
                        user: mockUser,
                        isAssumed: false,
                        mfaState: MfaState.Pending,
                        isRefreshed: false,
                        extraCookies: [
                            'extra=; Max-Age=0',
                        ],
                    },
                    {
                        user: assumedUser,
                        isAssumed: true,
                        mfaState: MfaState.Verified,
                        isRefreshed: true,
                        extraCookies: [
                            `extra=${assumedUser.name}`,
                        ],
                    },
                ],
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('only returns a pending session as a secure user', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const requestHeaders = toRequestHeaders(
                await backendAuthClient.createLoginHeaders(loginParams(mockUser.id, pendingMfa)),
            );

            assert.deepEquals(
                {
                    withCsrfToken: (
                        await backendAuthClient.getInsecureOrSecureUser({
                            requestHeaders,
                            isSignUpCookie: false,
                            allowUserAuthRefresh: false,
                            allowPendingMfa: true,
                        })
                    ).secureUser?.cookieSession.mfa,
                    withoutCsrfToken: await backendAuthClient.getInsecureOrSecureUser({
                        requestHeaders: {
                            cookie: requestHeaders.cookie,
                        },
                        isSignUpCookie: false,
                        allowUserAuthRefresh: false,
                        allowPendingMfa: true,
                    }),
                },
                {
                    withCsrfToken: pendingMfa,
                    withoutCsrfToken: {},
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('does not carry a verified second factor over to the next login', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const verifiedLoginHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id, staleVerifiedMfa),
            );
            const nextLoginHeaders = await backendAuthClient.createLoginHeaders({
                ...loginParams(mockUser.id, pendingMfa),
                requestHeaders: toRequestHeaders(verifiedLoginHeaders),
            });

            assert.deepEquals(
                {
                    isSameSession:
                        extractCsrfTokenFromSetCookies(nextLoginHeaders) ===
                        extractCsrfTokenFromSetCookies(verifiedLoginHeaders),
                    mfa: (
                        await backendAuthClient.getSecureUser({
                            requestHeaders: toRequestHeaders(nextLoginHeaders),
                            isSignUpCookie: false,
                            allowUserAuthRefresh: false,
                            allowPendingMfa: true,
                        })
                    )?.cookieSession.mfa,
                },
                {
                    isSameSession: true,
                    mfa: pendingMfa,
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('marks any session as having just verified a second factor', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    mfaTrustDuration: {
                        days: 30,
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            async function readSession(responseHeaders: Readonly<OutgoingHttpHeaders>) {
                return assertWrap.isDefined(
                    await backendAuthClient.getSecureUser({
                        requestHeaders: toRequestHeaders(responseHeaders),
                        isSignUpCookie: false,
                        allowUserAuthRefresh: false,
                        allowPendingMfa: true,
                    }),
                ).cookieSession;
            }

            async function isFreshlyVerified(responseHeaders: Readonly<OutgoingHttpHeaders>) {
                return !!(await backendAuthClient.requireFreshMfa({
                    requestHeaders: toRequestHeaders(responseHeaders),
                    isSignUpCookie: false,
                    allowUserAuthRefresh: false,
                    maxAge: {
                        minutes: 1,
                    },
                }));
            }

            const expectedVerification = {
                factor: MfaFactor.Email,
                isVerifiedNow: true,
                wasFreshBefore: false,
                isFreshAfter: true,
                isSameSession: true,
                trustCookies: [],
            };

            assert.deepEquals(
                await Promise.all(
                    [
                        pendingMfa,
                        staleVerifiedMfa,
                        notRequiredMfa,
                    ].map(async (startingMfa) => {
                        const loginHeaders = await backendAuthClient.createLoginHeaders(
                            loginParams(mockUser.id, startingMfa),
                        );
                        const earliestVerifiedAt = Date.now();
                        const verifiedHeaders = assertWrap.isDefined(
                            await backendAuthClient.markMfaVerified({
                                verifiedUserId: mockUser.id,
                                requestHeaders: toRequestHeaders(loginHeaders),
                                factor: MfaFactor.Email,
                            }),
                        );
                        const verifiedSession = await readSession(verifiedHeaders);

                        assert.strictEquals(verifiedSession.mfa.state, MfaState.Verified);

                        return {
                            factor: verifiedSession.mfa.factor,
                            isVerifiedNow: verifiedSession.mfa.verifiedAt >= earliestVerifiedAt,
                            wasFreshBefore: await isFreshlyVerified(loginHeaders),
                            isFreshAfter: await isFreshlyVerified(verifiedHeaders),
                            isSameSession:
                                extractCsrfTokenFromSetCookies(verifiedHeaders) ===
                                    extractCsrfTokenFromSetCookies(loginHeaders) &&
                                verifiedSession.sessionStartedAt ===
                                    (await readSession(loginHeaders)).sessionStartedAt,
                            trustCookies: findSetCookies(verifiedHeaders, AuthCookie.MfaTrust),
                        };
                    }),
                ),
                [
                    expectedVerification,
                    expectedVerification,
                    expectedVerification,
                ],
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('rejects expired sessions on every lookup and starts a new session on login', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    maxSessionDuration: {
                        seconds: 2,
                    },
                    sessionRefreshStartTime: {
                        seconds: 0,
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const expiredLoginHeaders = await backendAuthClient.createLoginHeaders(
                loginParams(mockUser.id, {
                    state: MfaState.Verified,
                    factor: MfaFactor.Totp,
                    verifiedAt: Date.now(),
                }),
            );
            await wait({
                seconds: 2.5,
            });

            const expiredRequest = {
                requestHeaders: toRequestHeaders(expiredLoginHeaders),
                isSignUpCookie: false,
                allowUserAuthRefresh: true,
            };
            const expiredVerification = await backendAuthClient.markMfaVerified({
                verifiedUserId: mockUser.id,
                requestHeaders: toRequestHeaders(expiredLoginHeaders),
                factor: MfaFactor.Totp,
            });
            const nextLoginHeaders = await backendAuthClient.createLoginHeaders({
                ...loginParams(mockUser.id, pendingMfa),
                requestHeaders: toRequestHeaders(expiredLoginHeaders),
            });
            const nextVerification = await backendAuthClient.markMfaVerified({
                verifiedUserId: mockUser.id,
                requestHeaders: toRequestHeaders(nextLoginHeaders),
                factor: MfaFactor.Totp,
            });

            assert.deepEquals(
                {
                    expiredUser: await backendAuthClient.getInsecureOrSecureUser(expiredRequest),
                    freshUser: await backendAuthClient.requireFreshMfa({
                        ...expiredRequest,
                        maxAge: {
                            minutes: 1,
                        },
                    }),
                    expiredVerification,
                    isNextLoginSameSession:
                        extractCsrfTokenFromSetCookies(nextLoginHeaders) ===
                        extractCsrfTokenFromSetCookies(expiredLoginHeaders),
                    isNextLoginVerified: !!nextVerification,
                },
                {
                    expiredUser: {},
                    freshUser: undefined,
                    expiredVerification: undefined,
                    isNextLoginSameSession: false,
                    isNextLoginVerified: true,
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('gives a cookie with no session start the issue time of its JWT as its start', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        async function readSessionStart(responseHeaders: Readonly<OutgoingHttpHeaders>) {
            return assertWrap.isDefined(
                await backendAuthClient.getSecureUser({
                    requestHeaders: toRequestHeaders(responseHeaders),
                    isSignUpCookie: false,
                    allowUserAuthRefresh: false,
                }),
            ).cookieSession.sessionStartedAt;
        }

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const cookieParams = {
                hostOrigin: 'localhost',
                isDev: true,
                cookieDuration: {
                    minutes: 20,
                },
                jwtParams: await backendAuthClient.getJwtParams(),
            };
            const csrfToken = 'mock-csrf-token';
            const noStartHeaders = {
                'set-cookie': [
                    await generateAuthCookie(
                        {
                            userId: mockUser.id,
                            csrfToken,
                        },
                        cookieParams,
                    ),
                    generateCsrfCookie(csrfToken, cookieParams),
                ],
            };
            const jwtIssuedAt = await readSessionStart(noStartHeaders);

            /** JWT issue times only have one-second resolution. */
            await wait({
                seconds: 1.1,
            });

            assert.strictEquals(
                await readSessionStart(
                    await backendAuthClient.createLoginHeaders({
                        ...loginParams(mockUser.id),
                        requestHeaders: toRequestHeaders(noStartHeaders),
                    }),
                ),
                jwtIssuedAt,
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('cannot mark a second factor verified without a CSRF-checked session', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const pendingRequestHeaders = toRequestHeaders(
                await backendAuthClient.createLoginHeaders(loginParams(mockUser.id, pendingMfa)),
            );

            assert.deepEquals(
                await Promise.all(
                    [
                        {},
                        {
                            cookie: pendingRequestHeaders.cookie,
                        },
                    ].map(async (requestHeaders) => {
                        return await backendAuthClient.markMfaVerified({
                            verifiedUserId: mockUser.id,
                            requestHeaders,
                            factor: MfaFactor.Totp,
                        });
                    }),
                ),
                [
                    undefined,
                    undefined,
                ],
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('lets a trusted browser skip the second factor without counting as freshly verified', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                authClientConfigOverrides: {
                    isDev: false,
                    mfaTrustDuration: {
                        minutes: 2,
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const verifiedHeaders = assertWrap.isDefined(
                await backendAuthClient.markMfaVerified({
                    verifiedUserId: mockUser.id,
                    requestHeaders: toRequestHeaders(
                        await backendAuthClient.createLoginHeaders(
                            loginParams(mockUser.id, pendingMfa),
                        ),
                    ),
                    factor: MfaFactor.Totp,
                    trustDevice: true,
                }),
            );
            const verifiedMfa = assertWrap.isDefined(
                await backendAuthClient.getSecureUser({
                    requestHeaders: toRequestHeaders(verifiedHeaders),
                    isSignUpCookie: false,
                    allowUserAuthRefresh: false,
                }),
            ).cookieSession.mfa;

            assert.strictEquals(verifiedMfa.state, MfaState.Verified);

            await wait({
                milliseconds: 20,
            });

            /** A later login from the same browser, after its session cookies are gone. */
            const trustedMfa = await backendAuthClient.checkMfaTrust({
                requestHeaders: {
                    cookie: setCookieHeaderToRegularCookieHeader({
                        'set-cookie': findSetCookies(verifiedHeaders, '__Host-auth-vir-mfa-trust'),
                    }),
                },
                userId: mockUser.id,
                trustRevokedAt: undefined,
            });
            const trustedRequestHeaders = toRequestHeaders(
                await backendAuthClient.createLoginHeaders(
                    loginParams(mockUser.id, assertWrap.isDefined(trustedMfa)),
                ),
            );

            assert.deepEquals(
                {
                    trustCookieAttributes: findSetCookies(
                        verifiedHeaders,
                        '__Host-auth-vir-mfa-trust',
                    ).map((cookie) => cookie.split('; ').slice(1)),
                    trustedMfa,
                    isSignedIn: !!(await backendAuthClient.getSecureUser({
                        requestHeaders: trustedRequestHeaders,
                        isSignUpCookie: false,
                        allowUserAuthRefresh: false,
                    })),
                    isFreshlyVerified: !!(await backendAuthClient.requireFreshMfa({
                        requestHeaders: trustedRequestHeaders,
                        isSignUpCookie: false,
                        allowUserAuthRefresh: false,
                        maxAge: {
                            milliseconds: 10,
                        },
                    })),
                },
                {
                    trustCookieAttributes: [
                        [
                            'HttpOnly',
                            'Path=/',
                            'SameSite=Strict',
                            'MAX-AGE=120',
                            'Secure',
                        ],
                    ],
                    trustedMfa: verifiedMfa,
                    isSignedIn: true,
                    isFreshlyVerified: false,
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('rejects MFA trust that is revoked, stale, forged, or for another user', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
                seedDataOverride: twoUserSeedData,
                authClientConfigOverrides: {
                    mfaTrustDuration: {
                        days: 1,
                    },
                },
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const otherUser = await prismaClient.user.findFirstOrThrow({
                where: {
                    id: {
                        not: mockUser.id,
                    },
                },
                select: {
                    id: true,
                },
            });

            const now = getNowInUtcTimezone();
            const trust: MfaTrust = {
                userId: mockUser.id,
                factor: MfaFactor.Totp,
                verifiedAt: toTimestamp(
                    calculateRelativeDate(now, {
                        hours: -1,
                    }),
                ),
            };
            /** Outlives the configured trust duration, like a token issued before it was shortened. */
            const trustJwtParams = {
                ...(await backendAuthClient.getJwtParams()),
                jwtDuration: {
                    days: 30,
                },
            };
            const trustCookie = `${AuthCookie.MfaTrust}=${await signMfaTrustToken(trust, trustJwtParams)}`;
            const sessionCookie = setCookieHeaderToRegularCookieHeader(
                await backendAuthClient.createLoginHeaders(
                    loginParams(mockUser.id, staleVerifiedMfa),
                ),
            );

            const trustChecks: Record<
                string,
                PartialWithUndefined<{
                    cookie: string;
                    userId: UserId;
                    trustRevokedAt: number;
                }>
            > = {
                trusted: {},
                revokedEarlier: {
                    trustRevokedAt: trust.verifiedAt - 1,
                },
                revokedSince: {
                    trustRevokedAt: trust.verifiedAt,
                },
                otherUser: {
                    userId: otherUser.id,
                },
                stale: {
                    cookie: `${AuthCookie.MfaTrust}=${await signMfaTrustToken(
                        {
                            ...trust,
                            verifiedAt: toTimestamp(
                                calculateRelativeDate(now, {
                                    days: -2,
                                }),
                            ),
                        },
                        trustJwtParams,
                    )}`,
                },
                sessionJwt: {
                    cookie: sessionCookie.replace(`${AuthCookie.Auth}=`, `${AuthCookie.MfaTrust}=`),
                },
                garbage: {
                    cookie: `${AuthCookie.MfaTrust}=garbage`,
                },
                noTrustCookie: {
                    cookie: sessionCookie,
                },
            };
            const trustedMfa = {
                state: MfaState.Verified,
                factor: trust.factor,
                verifiedAt: trust.verifiedAt,
            } satisfies SessionMfa;

            assert.deepEquals(
                await mapObjectValues(
                    trustChecks,
                    async (name, {cookie = trustCookie, userId = mockUser.id, trustRevokedAt}) => {
                        return await backendAuthClient.checkMfaTrust({
                            requestHeaders: {
                                cookie,
                            },
                            userId,
                            trustRevokedAt,
                        });
                    },
                ),
                {
                    trusted: trustedMfa,
                    revokedEarlier: trustedMfa,
                    revokedSince: undefined,
                    otherUser: undefined,
                    stale: undefined,
                    sessionJwt: undefined,
                    garbage: undefined,
                    noTrustCookie: undefined,
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('never trusts a browser when mfaTrustDuration is not configured', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const pendingRequestHeaders = toRequestHeaders(
                await backendAuthClient.createLoginHeaders(loginParams(mockUser.id, pendingMfa)),
            );

            await assert.throws(
                () => {
                    return backendAuthClient.markMfaVerified({
                        verifiedUserId: mockUser.id,
                        requestHeaders: pendingRequestHeaders,
                        factor: MfaFactor.Totp,
                        trustDevice: true,
                    });
                },
                {
                    matchMessage: 'mfaTrustDuration',
                },
            );

            assert.isUndefined(
                await backendAuthClient.checkMfaTrust({
                    requestHeaders: {
                        cookie: `${AuthCookie.MfaTrust}=${await signMfaTrustToken(
                            {
                                userId: mockUser.id,
                                factor: MfaFactor.Totp,
                                verifiedAt: Date.now(),
                            },
                            await backendAuthClient.getJwtParams(),
                        )}`,
                    },
                    userId: mockUser.id,
                    trustRevokedAt: undefined,
                }),
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
    it('clears the MFA trust cookie it sets outside of dev', async (testContext) => {
        const {backendAuthClient, prismaClient, adapter} = await setupBackendAuthClientTest({
            testContext,
            authClientConfigOverrides: {
                isDev: false,
            },
        });

        try {
            assert.deepEquals(
                await backendAuthClient.clearMfaTrust({
                    requestHeaders: {},
                }),
                {
                    'set-cookie': [
                        '__Host-auth-vir-mfa-trust=redacted; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=0; Secure',
                    ],
                },
            );
        } finally {
            await prismaClient.$disconnect();
            await adapter.pgliteClient.close();
        }
    });
});
