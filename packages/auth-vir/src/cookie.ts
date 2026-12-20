import {check} from '@augment-vir/assert';
import {
    escapeStringForRegExp,
    safeMatch,
    type PartialWithUndefined,
    type Primitive,
    type SelectFrom,
} from '@augment-vir/common';
import {convertDuration, type AnyDuration} from 'date-vir';
import {parseUrl} from 'url-vir';
import {type CreateJwtParams, type ParseJwtParams, type ParsedJwt} from './jwt/jwt.js';
import {createUserJwt, parseUserJwt, type JwtUserData} from './jwt/user-jwt.js';

/**
 * Cookie header names supported by default.
 *
 * @category Internal
 */
export enum AuthCookie {
    /** Used for a full user login auth. */
    Auth = 'auth',
    /** Use for a temporary "just signed up" auth. */
    SignUp = 'sign-up',
    /** Used for storing the CSRF token. Not `HttpOnly` so that frontend JS can read it. */
    Csrf = 'auth-vir-csrf',
    /**
     * Marks a browser that a user chose to trust while verifying a second factor, so that user's
     * later logins there can skip the second factor.
     */
    MfaTrust = 'auth-vir-mfa-trust',
}

/**
 * Which cookies get the `__Host-` prefix outside of dev. The CSRF cookie is excluded because
 * frontends on sibling subdomains must be able to read it (see `csrfCookieOrigin` in the backend
 * auth client).
 */
const isHostPrefixedCookie: Record<AuthCookie, boolean> = {
    [AuthCookie.Auth]: true,
    [AuthCookie.SignUp]: true,
    [AuthCookie.Csrf]: false,
    [AuthCookie.MfaTrust]: true,
};

/**
 * Browsers only store a cookie named with the `__Host-` prefix when it is `Secure`, has `Path=/`,
 * and has no `Domain`, so a sibling subdomain cannot plant one. Dev skips it because dev cookies
 * are not `Secure`. Prefixed cookies are generated without `Domain` to satisfy that rule.
 */
function usesHostPrefix({
    cookieName,
    isDev,
}: Readonly<{
    cookieName: AuthCookie;
    isDev: boolean | undefined;
}>) {
    return isHostPrefixedCookie[cookieName] && !isDev;
}

/**
 * Resolves the full name of an auth-vir cookie: appends `cookieNameSuffix` when provided and, for
 * every cookie but the CSRF cookie outside of dev, prepends the `__Host-` prefix.
 *
 * @category Internal
 * @example
 *
 * ```ts
 * resolveCookieName({cookieName: AuthCookie.Auth, cookieNameSuffix: 'staging'}); // '__Host-auth-staging'
 * resolveCookieName({cookieName: AuthCookie.Auth, isDev: true}); // 'auth'
 * resolveCookieName({cookieName: AuthCookie.Csrf}); // 'auth-vir-csrf'
 * ```
 */
export function resolveCookieName({
    cookieName,
    cookieNameSuffix,
    isDev,
}: Readonly<
    {
        cookieName: AuthCookie;
    } & PartialWithUndefined<{
        cookieNameSuffix: string;
        isDev: boolean;
    }>
>): string {
    return [
        usesHostPrefix({
            cookieName,
            isDev,
        })
            ? `__Host-${cookieName}`
            : cookieName,
        cookieNameSuffix,
    ]
        .filter(check.isTruthy)
        .join('-');
}

/**
 * Reads one cookie's value out of a `Cookie` header (or `document.cookie`). Only matches at a
 * cookie boundary, so neither a cookie whose name merely ends with `resolvedCookieName` (`oauth=`)
 * nor a `name=value` sequence inside another cookie's value counts.
 *
 * @category Internal
 */
export function readCookieValue({
    rawCookie,
    resolvedCookieName,
}: Readonly<{
    rawCookie: string;
    /** The full cookie name, as produced by {@link resolveCookieName}. */
    resolvedCookieName: string;
}>) {
    const [
        ,
        value,
    ] = safeMatch(
        rawCookie,
        new RegExp(String.raw`(?:^|;\s*)${escapeStringForRegExp(resolvedCookieName)}=([^;]+)`),
    );

    return value || undefined;
}

/**
 * Parameters for {@link generateAuthCookie}.
 *
 * @category Internal
 */
export type CookieParams = {
    /**
     * The origin of the host (backend) service that cookies will be included in all requests to.
     * This should be restricted to just your host (backend) origin for security purposes. Outside
     * of dev, this is only used for the CSRF cookie: the other cookies have no `Domain`, so
     * browsers only send them to the exact host that set them.
     *
     * @example 'https://www.example.com'
     */
    hostOrigin: string;
    /**
     * The max duration of this cookie. Or, in other words, the max user session duration before
     * they're logged out.
     */
    cookieDuration: AnyDuration;
    /**
     * All JWT parameters required for generating the encrypted JWT that will be embedded in the
     * Cookie. Note that all JWT keys contained herein should never shared with any frontend,
     * client, etc.
     */
    jwtParams: Readonly<CreateJwtParams>;
} & PartialWithUndefined<{
    /**
     * Which auth cookie name to use.
     *
     * @default AuthCookie.Auth
     */
    authCookie: AuthCookie;
    /**
     * Is set to `true` (which should only be done in development environments), the cookie will be
     * allowed in insecure requests (non HTTPS requests).
     *
     * @default false
     */
    isDev: boolean;
    /**
     * Optional suffix appended to cookie names (e.g., `'staging'` produces `__Host-auth-staging`,
     * or `auth-staging` in dev; see {@link resolveCookieName}). When `undefined`, cookie names are
     * unchanged. Useful for running multiple environments on the same domain without cookie
     * collisions.
     */
    cookieNameSuffix: string;
}>;

function generateSetCookie({
    cookieName,
    value,
    httpOnly,
    cookieConfig,
}: {
    cookieName: AuthCookie;
    value: string;
    httpOnly: boolean;
    cookieConfig: Readonly<SelectFrom<CookieParams, {hostOrigin: true; isDev: true}>> &
        PartialWithUndefined<
            SelectFrom<CookieParams, {cookieDuration: true; cookieNameSuffix: true}>
        >;
}): string {
    return generateCookie({
        [resolveCookieName({
            cookieName,
            cookieNameSuffix: cookieConfig.cookieNameSuffix,
            isDev: cookieConfig.isDev,
        })]: value,
        Domain: usesHostPrefix({
            cookieName,
            isDev: cookieConfig.isDev,
        })
            ? undefined
            : parseUrl(cookieConfig.hostOrigin).hostname,
        HttpOnly: httpOnly,
        Path: '/',
        SameSite: 'Strict',
        'MAX-AGE': cookieConfig.cookieDuration
            ? convertDuration(cookieConfig.cookieDuration, {
                  seconds: true,
              }).seconds
            : 0,
        Secure: !cookieConfig.isDev,
    });
}

/**
 * Generate a secure cookie that stores the user JWT data. Used in host (backend) code.
 *
 * @category Internal
 */
export async function generateAuthCookie(
    userJwtData: Readonly<JwtUserData>,
    cookieConfig: Readonly<CookieParams>,
): Promise<string> {
    return generateSetCookie({
        cookieName: cookieConfig.authCookie || AuthCookie.Auth,
        value: await createUserJwt(userJwtData, cookieConfig.jwtParams),
        httpOnly: true,
        cookieConfig,
    });
}

/**
 * Generate a CSRF token cookie. This cookie is intentionally not `HttpOnly` so that frontend
 * JavaScript can read it and inject the value as a request header for double-submit verification.
 *
 * The CSRF cookie uses a fixed 400-day MAX-AGE rather than matching the auth cookie duration. 400
 * days is the cross-browser safe maximum (Chrome caps cookie lifetimes at 400 days; other browsers
 * accept it as-is). The CSRF token is only meaningful when paired with a valid JWT, so it doesn't
 * need its own expiration management. It gets regenerated on every fresh login.
 *
 * @category Internal
 */
export function generateCsrfCookie(
    csrfToken: string,
    cookieConfig: Readonly<SelectFrom<CookieParams, {hostOrigin: true; isDev: true}>> &
        PartialWithUndefined<{cookieNameSuffix: string}>,
): string {
    return generateSetCookie({
        cookieName: AuthCookie.Csrf,
        value: csrfToken,
        httpOnly: false,
        cookieConfig: {
            ...cookieConfig,
            cookieDuration: {
                days: 400,
            },
        },
    });
}

/**
 * Generate a cookie value that will clear the previous auth cookie. Use this when signing out.
 *
 * @category Internal
 */
export function clearAuthCookie(
    cookieConfig: Readonly<SelectFrom<CookieParams, {hostOrigin: true; isDev: true}>> &
        PartialWithUndefined<{authCookie: AuthCookie; cookieNameSuffix: string}>,
) {
    return generateSetCookie({
        cookieName: cookieConfig.authCookie || AuthCookie.Auth,
        value: 'redacted',
        httpOnly: true,
        cookieConfig: {
            ...cookieConfig,
            /** Force `MAX-AGE=0` so the browser deletes the cookie. */
            cookieDuration: undefined,
        },
    });
}

/**
 * Generate the cookie that makes a browser trusted to skip the second factor.
 *
 * @category Internal
 */
export function generateMfaTrustCookie(
    /** A token from `signMfaTrustToken`. */
    mfaTrustToken: string,
    cookieConfig: Readonly<
        SelectFrom<
            CookieParams,
            {hostOrigin: true; isDev: true; cookieDuration: true; cookieNameSuffix: true}
        >
    >,
): string {
    return generateSetCookie({
        cookieName: AuthCookie.MfaTrust,
        value: mfaTrustToken,
        httpOnly: true,
        cookieConfig,
    });
}

/**
 * Generate a cookie value that will clear the MFA trust cookie, so the browser it is sent to owes a
 * second factor again on its next login.
 *
 * @category Internal
 */
export function clearMfaTrustCookie(
    cookieConfig: Readonly<SelectFrom<CookieParams, {hostOrigin: true; isDev: true}>> &
        PartialWithUndefined<{cookieNameSuffix: string}>,
) {
    return generateSetCookie({
        cookieName: AuthCookie.MfaTrust,
        value: 'redacted',
        httpOnly: true,
        cookieConfig: {
            ...cookieConfig,
            /** Same `MAX-AGE=0` reasoning as {@link clearAuthCookie}. */
            cookieDuration: undefined,
        },
    });
}

/**
 * Generate a cookie value that will clear the CSRF token cookie. Use this when signing out.
 *
 * @category Internal
 */
export function clearCsrfCookie(
    cookieConfig: Readonly<SelectFrom<CookieParams, {hostOrigin: true; isDev: true}>> &
        PartialWithUndefined<{cookieNameSuffix: string}>,
) {
    return generateSetCookie({
        cookieName: AuthCookie.Csrf,
        value: 'redacted',
        httpOnly: false,
        cookieConfig: {
            ...cookieConfig,
            /** Same `MAX-AGE=0` reasoning as {@link clearAuthCookie}. */
            cookieDuration: undefined,
        },
    });
}

/**
 * Generate a cookie string from a raw set of parameters.
 *
 * @category Internal
 */
export function generateCookie(
    params: Readonly<Record<string, Exclude<Primitive, symbol>>>,
): string {
    return Object.entries(params)
        .map(
            ([
                key,
                value,
            ]): string | undefined => {
                if (value == undefined || value === false) {
                    return undefined;
                } else if (value === '' || value === true) {
                    return key;
                } else {
                    return [
                        key,
                        value,
                    ].join('=');
                }
            },
        )
        .filter(check.isTruthy)
        .join('; ');
}

/**
 * Extract an auth cookie from a cookie string. Used in host (backend) code.
 *
 * @category Internal
 * @returns The extracted auth Cookie JWT data or `undefined` if no valid auth JWT data was found.
 */
export async function extractCookieJwt({
    rawCookie,
    jwtParams,
    cookieName,
    cookieNameSuffix,
    isDev,
}: {
    rawCookie: string;
    jwtParams: Readonly<ParseJwtParams>;
    cookieName: AuthCookie;
    /** Must match the `isDev` used to generate the cookie, since it changes the cookie's name. */
    isDev: boolean;
} & PartialWithUndefined<{
    cookieNameSuffix: string;
}>): Promise<undefined | ParsedJwt<JwtUserData>> {
    const rawJwt = readCookieValue({
        rawCookie,
        resolvedCookieName: resolveCookieName({
            cookieName,
            cookieNameSuffix,
            isDev,
        }),
    });

    if (!rawJwt) {
        return undefined;
    }

    return await parseUserJwt(rawJwt, jwtParams);
}
