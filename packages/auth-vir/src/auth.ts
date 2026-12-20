import {type PartialWithUndefined, type SelectFrom} from '@augment-vir/common';
import {type FullDate, toTimestamp, type UtcTimezone} from 'date-vir';
import {
    type AuthCookie,
    clearAuthCookie,
    clearCsrfCookie,
    type CookieParams,
    extractCookieJwt,
    generateAuthCookie,
    generateCsrfCookie,
} from './cookie.js';
import {type CsrfHeaderNameOption, generateCsrfToken, resolveCsrfHeaderName} from './csrf-token.js';
import {type ParsedJwt, type ParseJwtParams} from './jwt/jwt.js';
import {type JwtUserData} from './jwt/user-jwt.js';
import {isMfaSatisfied, MfaState, type SessionMfa} from './mfa/session-mfa.js';

/**
 * All possible headers container types supported by {@link extractUserIdFromRequestHeaders}.
 *
 * @category Internal
 */
export type HeaderContainer = Record<string, string[] | undefined | string | number> | Headers;

function readHeader(headers: HeaderContainer, headerName: string): string | undefined {
    if (headers instanceof Headers) {
        return headers.get(headerName) || undefined;
    } else {
        const value = headers[headerName];

        if (value == undefined) {
            return undefined;
        } else if (Array.isArray(value)) {
            return value[0];
        } else {
            return String(value);
        }
    }
}

/**
 * Output from {@link extractUserIdFromRequestHeaders}.
 *
 * @category Internal
 */
export type UserIdResult<UserId extends string | number> = {
    userId: UserId;
    jwtExpiration: FullDate<UtcTimezone>;
    /** When the JWT was issued (`iat` claim). */
    jwtIssuedAt: FullDate<UtcTimezone>;
    cookieName: AuthCookie;
    /** The CSRF token embedded in the JWT. */
    csrfToken: string;
    /**
     * Unix milliseconds when the session started. Falls back to the JWT issue time for older
     * cookies.
     */
    sessionStartedAt: number;
    /** {@link MfaState.NotRequired} for JWTs issued before MFA support. */
    mfa: SessionMfa;
};

function createUserIdResult<UserId extends string | number>(
    jwt: Readonly<ParsedJwt<JwtUserData>>,
    cookieName: AuthCookie,
): UserIdResult<UserId> {
    return {
        userId: jwt.data.userId satisfies JwtUserData['userId'] as UserId,
        jwtExpiration: jwt.jwtExpiration,
        jwtIssuedAt: jwt.jwtIssuedAt,
        cookieName,
        csrfToken: jwt.data.csrfToken,
        sessionStartedAt: jwt.data.sessionStartedAt ?? toTimestamp(jwt.jwtIssuedAt),
        mfa: jwt.data.mfa || {
            state: MfaState.NotRequired,
        },
    };
}

function readCsrfTokenHeader(
    headers: HeaderContainer,
    csrfHeaderNameOption: Readonly<CsrfHeaderNameOption>,
): string | undefined {
    return readHeader(headers, resolveCsrfHeaderName(csrfHeaderNameOption));
}

/**
 * Extract the user id from a request by checking both the request cookie and CSRF token. This is
 * used by host (backend) code to help verify a request. After extracting the user id using this,
 * you should compare it to users stored in your database.
 *
 * @category Auth : Host
 * @returns The extracted user id or `undefined` if no valid auth headers exist, or if the session
 *   still owes a second factor and `allowPendingMfa` is not set.
 */
export async function extractUserIdFromRequestHeaders<UserId extends string | number>({
    headers,
    jwtParams,
    csrfHeaderNameOption,
    cookieName,
    cookieNameSuffix,
    isDev,
    allowPendingMfa,
}: Readonly<
    {
        headers: HeaderContainer;
        jwtParams: Readonly<ParseJwtParams>;
        csrfHeaderNameOption: Readonly<CsrfHeaderNameOption>;
        cookieName: AuthCookie;
        /** Must match the `isDev` used to generate the cookie, since it changes the cookie's name. */
        isDev: boolean;
    } & PartialWithUndefined<{
        cookieNameSuffix: string;
        /**
         * Also return sessions that still owe a second factor. Their user is not signed in yet, so
         * only set this where that second factor gets verified.
         */
        allowPendingMfa: boolean;
    }>
>): Promise<Readonly<UserIdResult<UserId>> | undefined> {
    try {
        const csrfToken = readCsrfTokenHeader(headers, csrfHeaderNameOption);
        const cookie = readHeader(headers, 'cookie');

        if (!cookie || !csrfToken) {
            return undefined;
        }

        const jwt = await extractCookieJwt({
            rawCookie: cookie,
            jwtParams,
            cookieName,
            cookieNameSuffix,
            isDev,
        });

        if (!jwt || jwt.data.csrfToken !== csrfToken) {
            return undefined;
        }

        const userIdResult = createUserIdResult<UserId>(jwt, cookieName);

        return isMfaSatisfied[userIdResult.mfa.state] ||
            (allowPendingMfa && Date.now() < toTimestamp(jwt.jwtExpiration))
            ? userIdResult
            : undefined;
    } catch {
        return undefined;
    }
}

/**
 * Extract a user id from just the cookie, without CSRF token validation. This is _less secure_ than
 * {@link extractUserIdFromRequestHeaders} as a result. This should only be used in rare
 * circumstances where you cannot rely on client-side JavaScript to insert the CSRF token. A session
 * that still owes a second factor is never returned.
 *
 * @deprecated Prefer {@link extractUserIdFromRequestHeaders} instead: it is more secure.
 * @category Auth : Host
 */
export async function insecureExtractUserIdFromCookieAlone<UserId extends string | number>({
    headers,
    jwtParams,
    cookieName,
    cookieNameSuffix,
    isDev,
}: Readonly<
    {
        headers: HeaderContainer;
        jwtParams: Readonly<ParseJwtParams>;
        cookieName: AuthCookie;
        /** Must match the `isDev` used to generate the cookie, since it changes the cookie's name. */
        isDev: boolean;
    } & PartialWithUndefined<{
        cookieNameSuffix: string;
    }>
>): Promise<Readonly<UserIdResult<UserId>> | undefined> {
    try {
        const cookie = readHeader(headers, 'cookie');

        if (!cookie) {
            return undefined;
        }

        const jwt = await extractCookieJwt({
            rawCookie: cookie,
            jwtParams,
            cookieName,
            cookieNameSuffix,
            isDev,
        });

        if (!jwt) {
            return undefined;
        }

        const userIdResult = createUserIdResult<UserId>(jwt, cookieName);

        return isMfaSatisfied[userIdResult.mfa.state] ? userIdResult : undefined;
    } catch {
        return undefined;
    }
}

/**
 * Used by host (backend) code to set headers on a response object. Sets both the auth JWT cookie
 * and the CSRF token cookie. The CSRF cookie is not `HttpOnly` so that frontend JavaScript can read
 * it and inject the value as a request header.
 *
 * The session these headers start owes no second factor. For a multi-factor login, use
 * `BackendAuthClient.createLoginHeaders` instead.
 *
 * @category Auth : Host
 */
export async function generateSuccessfulLoginHeaders(
    /** The id from your database of the user you're authenticating. */
    userId: string | number,
    cookieConfig: Readonly<CookieParams>,
    /**
     * The timestamp (in milliseconds) when the session originally started. If not provided, the
     * current time will be used (for new sessions).
     */
    sessionStartedAt?: number | undefined,
): Promise<Record<string, string[]>> {
    const csrfToken = generateCsrfToken();

    const authCookie = await generateAuthCookie(
        {
            csrfToken,
            userId,
            sessionStartedAt: sessionStartedAt ?? Date.now(),
        },
        cookieConfig,
    );

    const csrfCookie = generateCsrfCookie(csrfToken, cookieConfig);

    return {
        'set-cookie': [
            authCookie,
            csrfCookie,
        ],
    };
}

/**
 * Used by host (backend) code to set headers on a response object when the user has logged out or
 * failed to authorize.
 *
 * @category Auth : Host
 */
export function generateLogoutHeaders(
    cookieConfig: Readonly<SelectFrom<CookieParams, {hostOrigin: true; isDev: true}>> &
        PartialWithUndefined<{cookieNameSuffix: string}>,
    options?: Readonly<
        PartialWithUndefined<{
            /**
             * When `true`, the CSRF cookie is preserved (not cleared). Use this when clearing only
             * one cookie type (e.g., the auth cookie) while keeping the other active session (e.g.,
             * sign-up) that still needs its CSRF token.
             */
            preserveCsrf: boolean;
        }>
    >,
): Record<string, string[]> {
    return {
        'set-cookie': [
            clearAuthCookie(cookieConfig),
            ...(options?.preserveCsrf
                ? []
                : [
                      clearCsrfCookie(cookieConfig),
                  ]),
        ],
    };
}
