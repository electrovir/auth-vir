import {assert, assertWrap, check} from '@augment-vir/assert';
import {
    type AnyObject,
    type EmptyObject,
    ensureArray,
    filterMap,
    removeDuplicates,
    safeMatch,
    type SelectFrom,
    wait,
} from '@augment-vir/common';
import {describe, it, type UniversalTestContext} from '@augment-vir/test';
import {type IncomingHttpHeaders, type OutgoingHttpHeaders} from 'node:http';
import {
    createPrismaClient,
    type PrismaAddModelData,
    prismaApi,
    PrismaDatabaseEngine,
} from 'prisma-vir';
import {AuthCookie} from '../cookie.js';
import {type CsrfHeaderNameOption, resolveCsrfHeaderName} from '../csrf-token.js';
import {testPrismaConfigFilePath} from '../file-paths.mock.js';
import {type Prisma, PrismaClient, type User} from '../generated/client.js';
import {type UserId} from '../generated/models.js';
import {generateNewJwtKeys} from '../jwt/jwt-keys.js';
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

const defaultMockSeedData: PrismaAddModelData<PrismaClient, Prisma.TypeMap> = {
    User: [
        {
            name: 'fake user 1',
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

describe(BackendAuthClient.name, () => {
    it('gets a secure user', async (testContext) => {
        const {backendAuthClient, mockUser, prismaClient, adapter} =
            await setupBackendAuthClientTest({
                testContext,
            });

        try {
            assert.isDefined(mockUser, 'Failed to find mock user.');

            const cookieHeaders = await backendAuthClient.createLoginHeaders({
                isSignUpCookie: false,
                requestHeaders: {},
                userId: mockUser.id,
            });

            const requestHeaders: IncomingHttpHeaders = {
                [testCsrfHeaderName]: extractCsrfTokenFromSetCookies(cookieHeaders),
                cookie: setCookieHeaderToRegularCookieHeader(cookieHeaders),
            };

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

            const loginHeaders = await backendAuthClient.createLoginHeaders({
                isSignUpCookie: false,
                requestHeaders: {},
                userId: mockUser.id,
            });
            const userResult = await backendAuthClient.getSecureUser({
                requestHeaders: {
                    [testCsrfHeaderName]: extractCsrfTokenFromSetCookies(loginHeaders),
                    cookie: setCookieHeaderToRegularCookieHeader(loginHeaders),
                },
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

            const firstLoginHeaders = await backendAuthClient.createLoginHeaders({
                isSignUpCookie: false,
                requestHeaders: {},
                userId: mockUser.id,
            });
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
                    isSignUpCookie: false,
                    requestHeaders: existingSessionHeaders,
                    userId: mockUser.id,
                }),
            );
            const newSession = await readSession(
                await backendAuthClient.createLoginHeaders({
                    isSignUpCookie: false,
                    requestHeaders: existingSessionHeaders,
                    userId: mockUser.id,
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
    it('attaches extra cookies on login, secure user, and logout', async (testContext) => {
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

            const loginHeaders = await backendAuthClient.createLoginHeaders({
                isSignUpCookie: false,
                requestHeaders: {},
                userId: mockUser.id,
            });

            const userResult = await backendAuthClient.getSecureUser({
                requestHeaders: {
                    [testCsrfHeaderName]: extractCsrfTokenFromSetCookies(loginHeaders),
                    cookie: setCookieHeaderToRegularCookieHeader(loginHeaders),
                },
                isSignUpCookie: false,
                allowUserAuthRefresh: false,
            });
            assert.isDefined(userResult, 'No user result');

            const signUpLoginHeaders = await backendAuthClient.createLoginHeaders({
                isSignUpCookie: true,
                requestHeaders: {},
                userId: mockUser.id,
            });

            const logoutHeaders = await backendAuthClient.createLogoutHeaders({
                allCookies: true,
                requestHeaders: {},
            });

            assert.deepEquals(
                [
                    loginHeaders,
                    userResult.responseHeaders,
                    signUpLoginHeaders,
                    logoutHeaders,
                ].map((headers) => {
                    return ensureArray(headers['set-cookie'] || []).filter((cookie) => {
                        return cookie.startsWith('extra=');
                    });
                }),
                [
                    [
                        'extra=fake user 1',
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

            const cookieHeaders = await backendAuthClient.createLoginHeaders({
                isSignUpCookie: false,
                requestHeaders: {},
                userId: mockUser.id,
            });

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
                isSignUpCookie: false,
                requestHeaders,
                userId: mockUser.id,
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

            const cookieHeaders = await backendAuthClient.createLoginHeaders({
                isSignUpCookie: false,
                requestHeaders: {},
                userId: mockUser.id,
            });

            const requestHeaders: IncomingHttpHeaders = {
                [testCsrfHeaderName]: extractCsrfTokenFromSetCookies(cookieHeaders),
                cookie: setCookieHeaderToRegularCookieHeader(cookieHeaders),
            };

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
});
