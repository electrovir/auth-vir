import {assert} from '@augment-vir/assert';
import {describe, it} from '@augment-vir/test';
import {
    AuthCookie,
    clearAuthCookie,
    clearCsrfCookie,
    clearMfaTrustCookie,
    extractCookieJwt,
    generateAuthCookie,
    generateMfaTrustCookie,
    readCookieValue,
    resolveCookieName,
} from './cookie.js';
import {generateNewJwtKeys, parseJwtKeys} from './jwt/jwt-keys.js';
import {mockJwtParams} from './jwt/jwt.mock.js';
import {type JwtUserData} from './jwt/user-jwt.js';

async function getCookieParams() {
    const mockJwt: JwtUserData = {
        csrfToken: 'fake token',
        userId: 'fake id',
    };

    const jwtKeys = await parseJwtKeys(await generateNewJwtKeys());

    return {
        mockJwt,
        jwtKeys,
        cookieParams: {
            jwtParams: {
                ...mockJwtParams,
                jwtKeys,
            },
            cookieDuration: {
                days: 20,
            },
            hostOrigin: 'https://example.com',
        },
    };
}

describe(clearAuthCookie.name, () => {
    it('creates a clear cookie', () => {
        assert.strictEquals(
            clearAuthCookie({
                hostOrigin: 'my origin',
                isDev: true,
            }),
            'auth=redacted; Domain=my origin; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=0',
        );
    });
    it('uses a sign-up cookie name', () => {
        assert.strictEquals(
            clearAuthCookie({
                hostOrigin: 'my origin',
                authCookie: AuthCookie.SignUp,
                isDev: true,
            }),
            'sign-up=redacted; Domain=my origin; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=0',
        );
    });
    it('clears a host-only __Host- cookie outside of dev', () => {
        assert.strictEquals(
            clearAuthCookie({
                hostOrigin: 'https://example.com',
            }),
            '__Host-auth=redacted; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=0; Secure',
        );
    });
    /**
     * Callers pass a whole `CookieParams`, whose `cookieDuration` must not survive into the
     * clearing cookie: a non-zero `MAX-AGE` keeps the redacted cookie alive instead of deleting
     * it.
     */
    it('expires the cookie even when given a cookie duration', async () => {
        const {cookieParams} = await getCookieParams();

        assert.strictEquals(
            clearAuthCookie({
                ...cookieParams,
                hostOrigin: 'my origin',
                isDev: true,
            }),
            'auth=redacted; Domain=my origin; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=0',
        );
    });
});

describe(clearCsrfCookie.name, () => {
    it('expires the cookie even when given a cookie duration', async () => {
        const {cookieParams} = await getCookieParams();

        assert.strictEquals(
            clearCsrfCookie({
                ...cookieParams,
                hostOrigin: 'my origin',
                isDev: true,
            }),
            'auth-vir-csrf=redacted; Domain=my origin; Path=/; SameSite=Strict; MAX-AGE=0',
        );
    });
});

describe(generateMfaTrustCookie.name, () => {
    it('generates a host-only __Host- cookie that lasts for the cookie duration', () => {
        assert.strictEquals(
            generateMfaTrustCookie('mock-token', {
                hostOrigin: 'https://example.com',
                cookieDuration: {
                    minutes: 2,
                },
            }),
            '__Host-auth-vir-mfa-trust=mock-token; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=120; Secure',
        );
    });
    it('uses the cookie name suffix', () => {
        assert.startsWith(
            generateMfaTrustCookie('mock-token', {
                hostOrigin: 'https://example.com',
                cookieDuration: {
                    minutes: 2,
                },
                cookieNameSuffix: 'staging',
            }),
            '__Host-auth-vir-mfa-trust-staging=mock-token;',
        );
    });
});

describe(clearMfaTrustCookie.name, () => {
    it('clears a host-only __Host- cookie outside of dev', () => {
        assert.strictEquals(
            clearMfaTrustCookie({
                hostOrigin: 'https://example.com',
            }),
            '__Host-auth-vir-mfa-trust=redacted; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=0; Secure',
        );
    });
    it('expires the cookie even when given a cookie duration', async () => {
        const {cookieParams} = await getCookieParams();

        assert.strictEquals(
            clearMfaTrustCookie({
                ...cookieParams,
                hostOrigin: 'https://example.com',
                isDev: true,
            }),
            'auth-vir-mfa-trust=redacted; Domain=example.com; HttpOnly; Path=/; SameSite=Strict; MAX-AGE=0',
        );
    });
});

describe('cookie', () => {
    it('sets and extracts a cookie', async () => {
        const {jwtKeys, mockJwt, cookieParams} = await getCookieParams();

        assert.deepEquals(
            (
                await extractCookieJwt({
                    rawCookie: await generateAuthCookie(mockJwt, cookieParams),
                    jwtParams: {
                        ...mockJwtParams,
                        jwtKeys,
                    },
                    cookieName: AuthCookie.Auth,
                    isDev: false,
                })
            )?.data,
            mockJwt,
        );
    });
});

describe(generateAuthCookie.name, () => {
    it('generates a secure cookie by default', async () => {
        const {mockJwt, cookieParams} = await getCookieParams();

        const cookie = await generateAuthCookie(mockJwt, cookieParams);
        assert.endsWith(cookie, '; Secure');
    });
    it('generates a host-only __Host- cookie by default', async () => {
        const {mockJwt, cookieParams} = await getCookieParams();

        const cookie = await generateAuthCookie(mockJwt, cookieParams);
        assert.startsWith(cookie, '__Host-auth=');
        assert.lacksValue(cookie, 'Domain=');
    });
    it('can generate an insecure cookie', async () => {
        const {mockJwt, cookieParams} = await getCookieParams();

        const cookie = await generateAuthCookie(mockJwt, {
            ...cookieParams,
            isDev: true,
        });
        assert.lacksValue(cookie, 'Secure');
    });
    it('can use a sign-up cookie name', async () => {
        const {mockJwt, cookieParams} = await getCookieParams();

        const cookie = await generateAuthCookie(mockJwt, {
            ...cookieParams,
            authCookie: AuthCookie.SignUp,
        });
        assert.lacksValue(cookie, 'auth=');
        assert.hasValue(cookie, `${AuthCookie.SignUp}=`);
    });
});

describe(resolveCookieName.name, () => {
    it('prefixes the auth cookie with __Host- outside of dev', () => {
        assert.strictEquals(
            resolveCookieName({
                cookieName: AuthCookie.Auth,
            }),
            '__Host-auth',
        );
    });

    it('leaves the base name unchanged in dev', () => {
        assert.strictEquals(
            resolveCookieName({
                cookieName: AuthCookie.Auth,
                isDev: true,
            }),
            AuthCookie.Auth,
        );
    });

    it('appends the suffix with a hyphen', () => {
        assert.strictEquals(
            resolveCookieName({
                cookieName: AuthCookie.SignUp,
                cookieNameSuffix: 'staging',
            }),
            '__Host-sign-up-staging',
        );
    });

    it('never prefixes the CSRF cookie', () => {
        assert.strictEquals(
            resolveCookieName({
                cookieName: AuthCookie.Csrf,
                cookieNameSuffix: 'staging',
            }),
            'auth-vir-csrf-staging',
        );
    });
});

describe(readCookieValue.name, () => {
    it('ignores look-alike cookie names and values', () => {
        assert.strictEquals(
            readCookieValue({
                rawCookie: 'oauth=attacker; pref=auth=attacker; auth=victim',
                resolvedCookieName: 'auth',
            }),
            'victim',
        );
    });

    it('reads the first cookie in the header', () => {
        assert.strictEquals(
            readCookieValue({
                rawCookie: 'auth=victim; other=value',
                resolvedCookieName: 'auth',
            }),
            'victim',
        );
    });

    it('returns undefined when the cookie is missing', () => {
        assert.isUndefined(
            readCookieValue({
                rawCookie: 'oauth=attacker',
                resolvedCookieName: 'auth',
            }),
        );
    });
});

describe('extractCookieJwt with cookieNameSuffix', () => {
    it('can extract from a suffixed cookie', async () => {
        const {jwtKeys, mockJwt, cookieParams} = await getCookieParams();

        const suffixedCookie = await generateAuthCookie(mockJwt, {
            ...cookieParams,
            cookieNameSuffix: 'staging',
        });

        assert.deepEquals(
            (
                await extractCookieJwt({
                    rawCookie: suffixedCookie,
                    jwtParams: {
                        ...mockJwtParams,
                        jwtKeys,
                    },
                    cookieName: AuthCookie.Auth,
                    isDev: false,
                    cookieNameSuffix: 'staging',
                })
            )?.data,
            mockJwt,
        );
    });

    it('returns undefined when suffix does not match', async () => {
        const {jwtKeys, mockJwt, cookieParams} = await getCookieParams();

        const cookieWithoutSuffix = await generateAuthCookie(mockJwt, cookieParams);

        assert.isUndefined(
            await extractCookieJwt({
                rawCookie: cookieWithoutSuffix,
                jwtParams: {
                    ...mockJwtParams,
                    jwtKeys,
                },
                cookieName: AuthCookie.Auth,
                isDev: false,
                cookieNameSuffix: 'staging',
            }),
        );
    });
});
