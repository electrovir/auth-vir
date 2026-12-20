import {
    ensureArray,
    type AnyObject,
    type EmptyObject,
    type JsonCompatibleObject,
    type MaybePromise,
    type PartialWithUndefined,
    type RequireExactlyOne,
    type RequireOneOrNone,
} from '@augment-vir/common';
import {
    calculateRelativeDate,
    convertDuration,
    getNowInUtcTimezone,
    isDateAfter,
    type AnyDuration,
} from 'date-vir';
import {type IncomingHttpHeaders, type OutgoingHttpHeaders} from 'node:http';
import {checkValidShape} from 'object-shape-tester';
import {
    extractUserIdFromRequestHeaders,
    generateLogoutHeaders,
    insecureExtractUserIdFromCookieAlone,
    type UserIdResult,
} from '../auth.js';
import {
    AuthCookie,
    clearCsrfCookie,
    clearMfaTrustCookie,
    generateAuthCookie,
    generateCsrfCookie,
    generateMfaTrustCookie,
    readCookieValue,
    resolveCookieName,
    type CookieParams,
} from '../cookie.js';
import {generateCsrfToken, type CsrfHeaderNameOption} from '../csrf-token.js';
import {AuthHeaderName, mergeHeaderValues} from '../headers.js';
import {generateNewJwtKeys, parseJwtKeys, type JwtKeys, type RawJwtKeys} from '../jwt/jwt-keys.js';
import {defaultAllowedClockSkew, type CreateJwtParams, type ParseJwtParams} from '../jwt/jwt.js';
import {isMfaFresh} from '../mfa/is-mfa-fresh.js';
import {type MfaFactor} from '../mfa/mfa-factor.js';
import {signMfaTrustToken, verifyMfaTrustToken, type MfaTrust} from '../mfa/mfa-trust-token.js';
import {isMfaSatisfied, MfaState, sessionMfaShape, type SessionMfa} from '../mfa/session-mfa.js';
import {isSessionRefreshReady} from './is-session-refresh-ready.js';

/**
 * Output from `BackendAuthClient.getSecureUser()`.
 *
 * @category Internal
 */
export type GetUserResult<
    DatabaseUser extends AnyObject,
    UserId extends string | number = string | number,
> = {
    /** The retrieved user. */
    user: DatabaseUser;
    /**
     * When `true`, indicates that the current `user` result is as assumed user. This can only be
     * `true` if you've configured user assuming in `BackendAuthClient`.
     */
    isAssumed: boolean;
    /**
     * The session read from the request's verified auth cookie, such as for revoking sessions that
     * started before a password change.
     */
    cookieSession: {
        /** When `isAssumed` is `true`, this is the id of the user doing the assuming, not `user`. */
        userId: UserId;
        /**
         * Unix timestamp (in milliseconds) when the session started. Falls back to the JWT's issue
         * time for cookies that predate session start tracking.
         */
        sessionStartedAt: number;
        /**
         * Only {@link MfaState.Pending} when the user was requested with `allowPendingMfa`: such a
         * user is not signed in yet (see {@link isMfaSatisfied}).
         */
        mfa: SessionMfa;
    };
    /**
     * This should be merged into your own response headers. It usually contains auth cookie
     * duration refresh headers.
     */
    responseHeaders: OutgoingHttpHeaders;
};

/**
 * A session lookup checks the normal login cookie without refreshing it by default.
 *
 * @category Internal
 */
export type SessionRequest = {
    requestHeaders: Readonly<IncomingHttpHeaders>;
} & PartialWithUndefined<{
    /** Read the temporary sign-up cookie instead. */
    isSignUpCookie: boolean;
    /** Include refresh headers when the session is due for renewal. */
    allowUserAuthRefresh: boolean;
}>;

/**
 * Config for {@link BackendAuthClient}.
 *
 * @category Internal
 */
export type BackendAuthClientConfig<
    DatabaseUser extends AnyObject,
    UserId extends string | number,
    AssumedUserParams extends JsonCompatibleObject = EmptyObject,
> = Readonly<
    {
        csrf: Readonly<CsrfHeaderNameOption>;
        /** The origin of your backend that is offering auth cookies. */
        serviceOrigin: string;
        /** Finds the relevant user from your own database. */
        getUserFromDatabase: (userParams: {
            /** The user id extracted from the request cookie. */
            userId: UserId;
            /**
             * Start of the request's session in Unix milliseconds. Reject sessions older than the
             * user's last reset here. Undefined for an assumed user or a brand-new login.
             */
            sessionStartedAt: number | undefined;
            /** Indicates that we're loading the user from a sign up cookie. */
            isSignUpCookie: boolean;
            /**
             * If this is set, we're attempting to load a database user for the purpose of assuming
             * their user identity. Otherwise, this is `undefined`.
             */
            assumingUser: AssumedUserParams | undefined;
            requestHeaders: Readonly<IncomingHttpHeaders>;
        }) => MaybePromise<DatabaseUser | undefined | null>;
        /**
         * Get JWT keys produced by {@link generateNewJwtKeys}. Make sure that each time this is
         * called, the same JWT keys are returned (do not call {@link generateNewJwtKeys} each time
         * this is called). Any time the JWT keys change, all current sessions will terminate.
         */
        getJwtKeys: () => MaybePromise<Readonly<RawJwtKeys>>;
        /**
         * When `isDev` is set, cookies do not require HTTPS (so they can be used with
         * http://localhost).
         */
        isDev: boolean;
    } & PartialWithUndefined<{
        /** If this returns true, logging will be enabled while handling the relevant session. */
        enableLogging(params: {
            user: DatabaseUser | undefined;
            userId: UserId | undefined;
            assumedUserParams: AssumedUserParams | undefined;
        }): boolean;
        /**
         * Overwrite the header name used for tracking is an admin is assuming the identity of
         * another user.
         */
        assumedUserHeaderName: string;
        /**
         * Optionally generate a service origin from request headers. The generated origin is used
         * for set-cookie headers.
         */
        generateServiceOrigin(params: {
            requestHeaders: Readonly<IncomingHttpHeaders>;
        }): MaybePromise<undefined | string>;
        /** If provided, logs will be sent to this method. */
        log?: (message: string, extraData: AnyObject) => void;
        /**
         * Set this to allow specific users (determined by `canAssumeUser`) to assume the identity
         * of other users. This should only be used for admins so that they can troubleshoot user
         * issues.
         *
         * @see {@link AuthHeaderName}
         */
        assumeUser: {
            /**
             * Parse the assumed user header value.
             *
             * @see {@link AuthHeaderName}
             */
            parseAssumedUserHeaderValue: (
                /**
                 * The assumed user header value.
                 *
                 * @see {@link AuthHeaderName}
                 */
                data: string,
            ) => MaybePromise<
                | {
                      assumedUserParams: AssumedUserParams;
                      userId: UserId;
                  }
                | undefined
            >;
            /**
             * Return `true` to allow the current/original user to assume identities of other users.
             * Return `false` to block it. It is recommended to only return `true` for admin users.
             *
             * @see {@link AuthHeaderName}
             */
            canAssumeUser: (originalUser: DatabaseUser) => MaybePromise<boolean>;
        };
        /**
         * This determines how long a cookie will be valid until it needs to be refreshed.
         *
         * @default {minutes: 20}
         */
        userSessionIdleTimeout: Readonly<AnyDuration>;
        /**
         * Time to complete the second factor, capped at the session idle timeout.
         *
         * @default {minutes: 5}
         */
        pendingMfaDuration: Readonly<AnyDuration>;
        /**
         * How long into a user's session when we should start trying to refresh their session.
         *
         * @default {minutes: 2}
         */
        sessionRefreshStartTime: Readonly<AnyDuration>;
        /**
         * The maximum duration a session can last, regardless of activity. After this time, the
         * user will be logged out even if they are actively using the application.
         *
         * @default {days: 1.5}
         */
        maxSessionDuration: Readonly<AnyDuration>;
        /**
         * Allowed clock skew tolerance for JWT and CSRF token expiration checks. Accounts for
         * differences between server and client clocks.
         *
         * @default {minutes: 5}
         */
        allowedClockSkew: Readonly<AnyDuration>;
        /**
         * Optional separate origin for the CSRF cookie's `Domain` attribute. When set, the
         * non-`HttpOnly` CSRF cookie will use this origin's hostname instead of `serviceOrigin`.
         *
         * This is useful when the backend and frontend live on different subdomains that don't
         * share a common parent narrower than the top-level domain. The `HttpOnly` auth cookie
         * stays scoped to `serviceOrigin` (protecting it from unrelated subdomains), while the CSRF
         * cookie uses the broader domain so frontend JavaScript can read it via `document.cookie`.
         *
         * The CSRF token alone is not a security risk — it is only meaningful when paired with the
         * JWT embedded in the `HttpOnly` auth cookie.
         */
        csrfCookieOrigin: string;
        /**
         * Optional suffix appended to cookie names (e.g., `'staging'` produces
         * `__Host-auth-staging` (`auth-staging` in dev) and `auth-vir-csrf-staging`). When
         * `undefined`, cookie names are unchanged. Useful for running multiple environments on the
         * same domain without cookie collisions.
         */
        cookieNameSuffix: string;
        /**
         * Attach your own cookies to auth-vir's `set-cookie` headers so they share the auth
         * session's lifetime. Called whenever `getSecureUser` finds a user and whenever
         * `createLoginHeaders` or `markMfaVerified` runs (all with `session` set, unless the
         * session still owes a second factor), and from `createLogoutHeaders` (with `session` set
         * to `undefined`, meaning the returned cookies should clear yours). Not called from
         * `getInsecureUser`.
         */
        createExtraCookies(params: {
            requestHeaders: Readonly<IncomingHttpHeaders>;
            /** The params auth-vir is using for its own auth cookie in this response. */
            cookieParams: Readonly<CookieParams>;
            /**
             * On logout, this is `true` only when the sign-up cookie alone is being cleared.
             * Otherwise it matches the session's own cookie.
             */
            isSignUpCookie: boolean;
            /**
             * `undefined` on logout, on login when `getUserFromDatabase` finds no user for the
             * logged-in user id, and while the session still owes a second factor.
             */
            session:
                | {
                      user: DatabaseUser;
                      isAssumed: boolean;
                  }
                | undefined;
        }): MaybePromise<string | string[] | undefined>;
        /**
         * How long a browser stays trusted after `markMfaVerified` runs with `trustDevice` set:
         * until then, `checkMfaTrust` lets logins from that browser skip the second factor. A
         * stolen trust cookie skips the second factor for just as long. Leave this unset to never
         * trust browsers.
         */
        mfaTrustDuration: Readonly<AnyDuration>;
    }>
>;

const defaultSessionIdleTimeout: Readonly<AnyDuration> = {
    minutes: 20,
};

const defaultSessionRefreshStartTime: Readonly<AnyDuration> = {
    minutes: 2,
};

const defaultMaxSessionDuration: Readonly<AnyDuration> = {
    days: 1.5,
};

/**
 * An auth client for creating and validating JWTs embedded in cookies. This should only be used in
 * a backend environment as it accesses native Node packages.
 *
 * @category Auth : Host
 * @category Clients
 */
export class BackendAuthClient<
    DatabaseUser extends AnyObject,
    UserId extends string | number,
    AssumedUserParams extends AnyObject = EmptyObject,
> {
    protected cachedParsedJwtKeys: Record<string, Readonly<JwtKeys>> = {};

    constructor(
        protected readonly config: BackendAuthClientConfig<DatabaseUser, UserId, AssumedUserParams>,
    ) {}

    /**
     * Resolves the origin to use for CSRF cookie generation. Returns `csrfCookieOrigin` if
     * configured, otherwise falls back to the auth cookie origin.
     */
    protected resolveCsrfCookieOrigin(authCookieOrigin: string): string {
        return this.config.csrfCookieOrigin || authCookieOrigin;
    }

    /** Conditionally logs a message if logging is enabled for the given user context. */
    protected logForUser(
        params: {
            user: DatabaseUser | undefined;
            userId: UserId | undefined;
            assumedUserParams: AssumedUserParams | undefined;
        },
        message: string,
        extra?: Record<string, unknown>,
    ): void {
        if (this.config.enableLogging?.(params)) {
            const extraData = {
                userId: params.userId,
                ...extra,
            };

            if (this.config.log) {
                this.config.log(message, extraData);
            } else {
                console.info(`[auth-vir] ${message}`, extraData);
            }
        }
    }

    /** Get all the parameters used for cookie generation. */
    protected async getCookieParams({
        pendingMfa,
        isSignUpCookie,
        requestHeaders,
    }: {
        /**
         * Set this to `true` when we are setting the initial cookie right after a user signs up.
         * This allows them to auto-authorize when they verify their email address.
         *
         * This should only be set to `true` when a new user is signing up.
         */
        isSignUpCookie: boolean;
        requestHeaders: Readonly<IncomingHttpHeaders> | undefined;
        pendingMfa?: boolean | undefined;
    }): Promise<Readonly<CookieParams>> {
        const serviceOrigin = requestHeaders
            ? await this.config.generateServiceOrigin?.({
                  requestHeaders,
              })
            : undefined;

        const jwtParams = await this.getJwtParams();
        const cookieDuration = pendingMfa
            ? {
                  milliseconds: Math.min(
                      convertDuration(jwtParams.jwtDuration, {
                          milliseconds: true,
                      }).milliseconds,
                      convertDuration(
                          this.config.pendingMfaDuration || {
                              minutes: 5,
                          },
                          {
                              milliseconds: true,
                          },
                      ).milliseconds,
                  ),
              }
            : jwtParams.jwtDuration;

        return {
            cookieDuration,
            hostOrigin: serviceOrigin || this.config.serviceOrigin,
            jwtParams: {
                ...jwtParams,
                jwtDuration: cookieDuration,
            },
            isDev: this.config.isDev,
            authCookie: isSignUpCookie ? AuthCookie.SignUp : AuthCookie.Auth,
            cookieNameSuffix: this.config.cookieNameSuffix,
        };
    }

    /** Calls the provided `createExtraCookies` config, if any. */
    protected async createExtraCookies({
        cookieParams,
        requestHeaders,
        isSignUpCookie,
        session,
    }: {
        requestHeaders: Readonly<IncomingHttpHeaders>;
        isSignUpCookie: boolean;
        cookieParams?: Readonly<CookieParams> | undefined;
        session: {user: DatabaseUser; isAssumed: boolean} | undefined;
    }): Promise<string | string[] | undefined> {
        if (!this.config.createExtraCookies) {
            return undefined;
        }

        return await this.config.createExtraCookies({
            requestHeaders,
            cookieParams:
                cookieParams ||
                (await this.getCookieParams({
                    isSignUpCookie,
                    requestHeaders,
                })),
            isSignUpCookie,
            session,
        });
    }

    /** Calls the provided `getUserFromDatabase` config. */
    protected async getDatabaseUser({
        sessionStartedAt,
        isSignUpCookie,
        userId,
        assumingUser,
        requestHeaders,
    }: {
        userId: UserId | undefined;
        sessionStartedAt?: number | undefined;
        assumingUser: AssumedUserParams | undefined;
        isSignUpCookie: boolean;
        requestHeaders: IncomingHttpHeaders;
    }): Promise<undefined | DatabaseUser> {
        if (userId == undefined || userId === '') {
            return undefined;
        }

        const authenticatedUser = await this.config.getUserFromDatabase({
            sessionStartedAt,
            assumingUser,
            userId,
            isSignUpCookie,
            requestHeaders,
        });

        if (!authenticatedUser) {
            this.logForUser(
                {
                    user: undefined,
                    userId,
                    assumedUserParams: assumingUser,
                },
                'getUserFromDatabase returned no user',
                {
                    isSignUpCookie,
                },
            );
            return undefined;
        }

        return authenticatedUser;
    }

    /** The absolute lifetime of a session is independent of its most recent refresh. */
    protected isPastMaxSessionDuration(sessionStartedAt: number) {
        return (
            Date.now() - sessionStartedAt >=
            convertDuration(this.config.maxSessionDuration || defaultMaxSessionDuration, {
                milliseconds: true,
            }).milliseconds
        );
    }

    /** Creates a `'set-cookie'` header to refresh the user's session cookie. */
    protected async createCookieRefreshHeaders({
        userIdResult,
        requestHeaders,
    }: {
        userIdResult: Readonly<UserIdResult<UserId>>;
        requestHeaders: IncomingHttpHeaders;
    }): Promise<OutgoingHttpHeaders | undefined> {
        /** Refreshing would let a session that never passes its second factor stay alive. */
        if (!isMfaSatisfied[userIdResult.mfa.state]) {
            this.logForUser(
                {
                    user: undefined,
                    userId: userIdResult.userId,
                    assumedUserParams: undefined,
                },
                'Session refresh denied: second factor still owed',
            );
            return undefined;
        }

        const now = getNowInUtcTimezone();

        const clockSkew = this.config.allowedClockSkew || defaultAllowedClockSkew;

        /** Double check that the JWT hasn't already expired (with clock skew tolerance). */
        const isExpiredAlready = isDateAfter({
            fullDate: now,
            relativeTo: calculateRelativeDate(userIdResult.jwtExpiration, clockSkew),
        });

        if (isExpiredAlready) {
            this.logForUser(
                {
                    user: undefined,
                    userId: userIdResult.userId,
                    assumedUserParams: undefined,
                },
                'Session refresh denied: JWT already expired (even with clock skew tolerance)',
                {
                    jwtExpiration: userIdResult.jwtExpiration,
                    now: JSON.stringify(now),
                },
            );
            return undefined;
        }

        const sessionRefreshStartTime =
            this.config.sessionRefreshStartTime || defaultSessionRefreshStartTime;
        const isRefreshReady = isSessionRefreshReady({
            now,
            jwtIssuedAt: userIdResult.jwtIssuedAt,
            sessionRefreshStartTime,
        });

        if (isRefreshReady) {
            return await this.refreshLoginHeaders({
                userId: userIdResult.userId,
                cookieParams: await this.getCookieParams({
                    isSignUpCookie: userIdResult.cookieName === AuthCookie.SignUp,
                    requestHeaders,
                }),
                existingUserIdResult: userIdResult,
                mfa: userIdResult.mfa,
            });
        } else {
            this.logForUser(
                {
                    user: undefined,
                    userId: userIdResult.userId,
                    assumedUserParams: undefined,
                },
                'Session refresh skipped: not yet ready for refresh',
                {
                    jwtIssuedAt: userIdResult.jwtIssuedAt,
                    sessionRefreshStartTime,
                },
            );
            return undefined;
        }
    }

    /** Reads the user's assumed user headers and, if configured, gets the assumed user. */
    protected async getAssumedUser({
        requestHeaders,
        user,
    }: {
        user: DatabaseUser;
        requestHeaders: IncomingHttpHeaders;
    }): Promise<DatabaseUser | undefined> {
        if (!this.config.assumeUser || !(await this.config.assumeUser.canAssumeUser(user))) {
            return undefined;
        }

        const assumedUserHeader: string | undefined = ensureArray(
            requestHeaders[this.config.assumedUserHeaderName || AuthHeaderName.AssumedUser],
        )[0];

        if (!assumedUserHeader) {
            return undefined;
        }

        const parsedAssumedUserData =
            await this.config.assumeUser.parseAssumedUserHeaderValue(assumedUserHeader);

        if (parsedAssumedUserData?.userId == undefined || parsedAssumedUserData.userId === '') {
            return undefined;
        }

        const assumedUser = await this.getDatabaseUser({
            isSignUpCookie: false,
            userId: parsedAssumedUserData.userId,
            assumingUser: parsedAssumedUserData.assumedUserParams,
            requestHeaders,
        });

        return assumedUser;
    }

    /** Checks the session cookie and CSRF header without loading a database user. */
    protected async extractSessionUserId({
        requestHeaders,
        isSignUpCookie,
        allowPendingMfa,
    }: Readonly<{
        requestHeaders: Readonly<IncomingHttpHeaders>;
        isSignUpCookie: boolean;
        allowPendingMfa?: boolean | undefined;
    }>) {
        const session = await extractUserIdFromRequestHeaders<UserId>({
            headers: requestHeaders,
            jwtParams: await this.getJwtParams(),
            csrfHeaderNameOption: this.config.csrf,
            cookieName: isSignUpCookie ? AuthCookie.SignUp : AuthCookie.Auth,
            cookieNameSuffix: this.config.cookieNameSuffix,
            isDev: this.config.isDev,
            allowPendingMfa,
        });
        return session && !this.isPastMaxSessionDuration(session.sessionStartedAt)
            ? session
            : undefined;
    }

    /** Securely extract a user from their request headers. */
    public async getSecureUser({
        requestHeaders,
        isSignUpCookie = false,
        allowUserAuthRefresh,
        allowPendingMfa,
    }: Readonly<
        SessionRequest &
            PartialWithUndefined<{
                /**
                 * Also return users whose session still owes a second factor (see
                 * `cookieSession.mfa`). They are not signed in yet. Only set this where the second
                 * factor gets verified. Pending sessions never refresh or assume another user.
                 * `createExtraCookies` receives an undefined session so it can clear old cookies.
                 */
                allowPendingMfa: boolean;
            }>
    >): Promise<GetUserResult<DatabaseUser, UserId> | undefined> {
        const userIdResult = await this.extractSessionUserId({
            requestHeaders,
            isSignUpCookie,
            allowPendingMfa,
        });
        if (!userIdResult) {
            this.logForUser(
                {
                    user: undefined,
                    userId: undefined,
                    assumedUserParams: undefined,
                },
                'getSecureUser: failed to extract user ID from request headers (invalid JWT, missing cookie, CSRF mismatch, or second factor still owed)',
                {
                    isSignUpCookie,
                },
            );
            return undefined;
        }

        const user = await this.getDatabaseUser({
            userId: userIdResult.userId,
            sessionStartedAt: userIdResult.sessionStartedAt,
            assumingUser: undefined,
            isSignUpCookie,
            requestHeaders,
        });

        if (!user) {
            this.logForUser(
                {
                    user: undefined,
                    userId: userIdResult.userId,
                    assumedUserParams: undefined,
                },
                'getSecureUser: user not found in database',
                {
                    isSignUpCookie,
                },
            );
            return undefined;
        }

        const isSignedIn = isMfaSatisfied[userIdResult.mfa.state];

        const assumedUser = isSignedIn
            ? await this.getAssumedUser({
                  requestHeaders,
                  user,
              })
            : undefined;

        const cookieRefreshHeaders = allowUserAuthRefresh
            ? await this.createCookieRefreshHeaders({
                  userIdResult,
                  requestHeaders,
              })
            : undefined;

        /**
         * Always include the CSRF cookie so it gets re-established if the browser clears it. When
         * session refresh fires, its headers already include a CSRF cookie.
         */
        const sessionCookies =
            cookieRefreshHeaders?.['set-cookie'] ||
            generateCsrfCookie(userIdResult.csrfToken, {
                hostOrigin: this.resolveCsrfCookieOrigin(
                    (await this.config.generateServiceOrigin?.({
                        requestHeaders,
                    })) || this.config.serviceOrigin,
                ),
                isDev: this.config.isDev,
                cookieNameSuffix: this.config.cookieNameSuffix,
            });

        const session = {
            user: assumedUser || user,
            isAssumed: !!assumedUser,
        };

        return {
            ...session,
            cookieSession: {
                userId: userIdResult.userId,
                sessionStartedAt: userIdResult.sessionStartedAt,
                mfa: userIdResult.mfa,
            },
            responseHeaders: {
                'set-cookie': mergeHeaderValues(
                    sessionCookies,
                    await this.createExtraCookies({
                        requestHeaders,
                        isSignUpCookie,
                        session: isSignedIn ? session : undefined,
                    }),
                ),
            },
        };
    }

    /**
     * Get all the JWT params used when creating the auth cookie, in case you need them for
     * something else too.
     */
    public async getJwtParams(): Promise<Readonly<CreateJwtParams> & ParseJwtParams> {
        const rawJwtKeys = await this.config.getJwtKeys();

        const cacheKey = JSON.stringify(rawJwtKeys);

        const cachedParsedKeys = this.cachedParsedJwtKeys[cacheKey];
        const parsedKeys = cachedParsedKeys || (await parseJwtKeys(rawJwtKeys));

        if (!cachedParsedKeys) {
            this.cachedParsedJwtKeys = {
                [cacheKey]: parsedKeys,
            };
        }
        return {
            jwtKeys: parsedKeys,
            audience: 'server-context',
            issuer: 'server-auth',
            jwtDuration: this.config.userSessionIdleTimeout || defaultSessionIdleTimeout,
            allowedClockSkew: this.config.allowedClockSkew || defaultAllowedClockSkew,
        };
    }

    /** Use these headers to log out the user. */
    public async createLogoutHeaders(
        params: Readonly<
            RequireExactlyOne<{
                allCookies: true;
                isSignUpCookie: boolean;
            }> & {
                /**
                 * The to-log-out user's request headers, passed to `generateServiceOrigin` so the
                 * clearing cookies land on the same `Domain` the login cookies were set on. A
                 * cookie is only cleared when those domains match.
                 */
                requestHeaders: Readonly<IncomingHttpHeaders>;
            }
        >,
    ): Promise<
        Record<string, string | string[]> & {
            'set-cookie': string[];
        }
    > {
        const clearingAllCookies = !!params.allCookies;

        const signUpCookieHeaders =
            params.allCookies || params.isSignUpCookie
                ? generateLogoutHeaders(
                      await this.getCookieParams({
                          isSignUpCookie: true,
                          requestHeaders: params.requestHeaders,
                      }),
                      {
                          preserveCsrf: !clearingAllCookies,
                      },
                  )
                : undefined;
        const authCookieHeaders =
            params.allCookies || !params.isSignUpCookie
                ? generateLogoutHeaders(
                      await this.getCookieParams({
                          isSignUpCookie: false,
                          requestHeaders: params.requestHeaders,
                      }),
                      {
                          preserveCsrf: !clearingAllCookies,
                      },
                  )
                : undefined;

        /**
         * When `csrfCookieOrigin` is configured, the CSRF cookie lives on a broader domain than the
         * auth cookie. Clear it on that broader domain too so stale tokens don't linger.
         */
        const broadCsrfClearCookie =
            clearingAllCookies && this.config.csrfCookieOrigin
                ? clearCsrfCookie({
                      hostOrigin: this.config.csrfCookieOrigin,
                      isDev: this.config.isDev,
                      cookieNameSuffix: this.config.cookieNameSuffix,
                  })
                : undefined;

        return {
            'set-cookie': mergeHeaderValues(
                signUpCookieHeaders?.['set-cookie'],
                authCookieHeaders?.['set-cookie'],
                broadCsrfClearCookie,
                await this.createExtraCookies({
                    requestHeaders: params.requestHeaders,
                    isSignUpCookie: !authCookieHeaders,
                    session: undefined,
                }),
            ),
        };
    }

    /**
     * Refreshes a login session by reissuing the auth cookie with the same CSRF token and session
     * start instead of generating new ones.
     */
    protected async refreshLoginHeaders({
        userId,
        cookieParams,
        existingUserIdResult,
        mfa,
    }: {
        userId: UserId;
        cookieParams: Readonly<CookieParams>;
        existingUserIdResult: Readonly<UserIdResult<UserId>>;
        mfa: Readonly<SessionMfa>;
    }): Promise<Record<string, string | string[]>> {
        const authCookie = await generateAuthCookie(
            {
                csrfToken: existingUserIdResult.csrfToken,
                userId,
                sessionStartedAt: existingUserIdResult.sessionStartedAt,
                mfa,
            },
            cookieParams,
        );

        const csrfCookie = generateCsrfCookie(existingUserIdResult.csrfToken, {
            ...cookieParams,
            hostOrigin: this.resolveCsrfCookieOrigin(cookieParams.hostOrigin),
            cookieNameSuffix: this.config.cookieNameSuffix,
        });

        return {
            'set-cookie': [
                authCookie,
                csrfCookie,
            ],
        };
    }

    /** Generates login headers for a brand-new session (no existing JWT to reuse). */
    protected async generateFreshLoginHeaders(
        userId: UserId,
        cookieParams: Readonly<CookieParams>,
        mfa: Readonly<SessionMfa>,
    ): Promise<Record<string, string[]>> {
        const csrfToken = generateCsrfToken();

        const authCookie = await generateAuthCookie(
            {
                csrfToken,
                userId,
                sessionStartedAt: Date.now(),
                mfa,
            },
            cookieParams,
        );

        const csrfCookie = generateCsrfCookie(csrfToken, {
            ...cookieParams,
            hostOrigin: this.resolveCsrfCookieOrigin(cookieParams.hostOrigin),
            cookieNameSuffix: this.config.cookieNameSuffix,
        });

        return {
            'set-cookie': [
                authCookie,
                csrfCookie,
            ],
        };
    }

    /** Use these headers to log a user in. */
    public async createLoginHeaders({
        userId,
        requestHeaders,
        isSignUpCookie = false,
        mfa = {
            state: MfaState.NotRequired,
        },
        startNewSession,
    }: Readonly<
        {
            userId: UserId;
            requestHeaders: Readonly<IncomingHttpHeaders>;
        } & PartialWithUndefined<{
            isSignUpCookie: boolean;
            /**
             * Defaults to {@link MfaState.NotRequired} regardless of the request's existing cookie.
             * Pass {@link MfaState.Pending} when the user must verify a second factor before signing
             * in. After verification, call {@link BackendAuthClient.markMfaVerified}.
             */
            mfa: Readonly<SessionMfa>;
            /**
             * By default, a valid cookie for the same user keeps its CSRF token and session start
             * time, unless that session has outlived `maxSessionDuration`. Set this to always start
             * a new session instead, such as after revoking every session that started before a
             * password change.
             */
            startNewSession: boolean;
        }>
    >): Promise<OutgoingHttpHeaders> {
        const existingUserIdResult = startNewSession
            ? undefined
            : await this.extractSessionUserId({
                  requestHeaders,
                  isSignUpCookie,
                  allowPendingMfa: true,
              });

        return await this.createSessionHeaders({
            userId,
            requestHeaders,
            isSignUpCookie,
            mfa,
            existingUserIdResult:
                existingUserIdResult?.userId === userId ? existingUserIdResult : undefined,
        });
    }

    /**
     * Creates the headers that sign `userId` in. Continues the session of `existingUserIdResult`
     * (same CSRF token and session start) when given one, and starts a new session otherwise.
     */
    protected async createSessionHeaders({
        userId,
        requestHeaders,
        isSignUpCookie,
        mfa,
        existingUserIdResult,
        verifiedUser,
    }: Readonly<{
        verifiedUser?: DatabaseUser | undefined;
        userId: UserId;
        requestHeaders: Readonly<IncomingHttpHeaders>;
        isSignUpCookie: boolean;
        mfa: Readonly<SessionMfa>;
        existingUserIdResult: Readonly<UserIdResult<UserId>> | undefined;
    }>): Promise<OutgoingHttpHeaders> {
        if (!checkValidShape(mfa, sessionMfaShape)) {
            throw new TypeError('Invalid MFA state for login.');
        }

        const hasExistingOppositeCookie = !!readCookieValue({
            rawCookie: requestHeaders.cookie || '',
            resolvedCookieName: resolveCookieName({
                cookieName: isSignUpCookie ? AuthCookie.Auth : AuthCookie.SignUp,
                cookieNameSuffix: this.config.cookieNameSuffix,
                isDev: this.config.isDev,
            }),
        });

        const discardOppositeCookieHeaders = hasExistingOppositeCookie
            ? generateLogoutHeaders(
                  await this.getCookieParams({
                      isSignUpCookie: !isSignUpCookie,
                      requestHeaders,
                  }),
                  {
                      preserveCsrf: true,
                  },
              )
            : undefined;

        const cookieParams = await this.getCookieParams({
            isSignUpCookie,
            requestHeaders,
            pendingMfa: !isMfaSatisfied[mfa.state],
        });

        const newCookieHeaders = existingUserIdResult
            ? await this.refreshLoginHeaders({
                  userId,
                  cookieParams,
                  existingUserIdResult,
                  mfa,
              })
            : await this.generateFreshLoginHeaders(userId, cookieParams, mfa);

        const user =
            this.config.createExtraCookies && isMfaSatisfied[mfa.state]
                ? verifiedUser ||
                  (await this.getDatabaseUser({
                      userId,
                      sessionStartedAt: existingUserIdResult?.sessionStartedAt,
                      assumingUser: undefined,
                      isSignUpCookie,
                      requestHeaders,
                  }))
                : undefined;

        return {
            ...newCookieHeaders,
            'set-cookie': mergeHeaderValues(
                newCookieHeaders['set-cookie'],
                discardOppositeCookieHeaders?.['set-cookie'],
                await this.createExtraCookies({
                    cookieParams,
                    requestHeaders,
                    isSignUpCookie,
                    session: user
                        ? {
                              user,
                              isAssumed: false,
                          }
                        : undefined,
                }),
            ),
            ...(isSignUpCookie
                ? {
                      [AuthHeaderName.IsSignUpAuth]: 'true',
                  }
                : {}),
        };
    }

    /**
     * Use these headers once you have verified a second factor for the request's session. The
     * session then counts as having verified `factor` just now, whether it was pending, was already
     * verified (a step-up), or owed no second factor.
     *
     * Check the factor yourself against `cookieSession.userId` from the same request. An assumed
     * user does not own the session.
     *
     * @returns `undefined` if the session is invalid, expired, revoked or belongs to another user.
     */
    public async markMfaVerified({
        requestHeaders,
        verifiedUserId,
        factor,
        isSignUpCookie = false,
        trustDevice,
    }: Readonly<
        {
            requestHeaders: Readonly<IncomingHttpHeaders>;
            /** The account whose factor you verified. */
            verifiedUserId: UserId;
            factor: MfaFactor;
        } & PartialWithUndefined<{
            isSignUpCookie: boolean;
            /**
             * Also trust this browser, so that {@link BackendAuthClient.checkMfaTrust} lets its
             * later logins skip the second factor. Throws when the config has no
             * `mfaTrustDuration`.
             */
            trustDevice: boolean;
        }>
    >) {
        const userIdResult = await this.extractSessionUserId({
            requestHeaders,
            isSignUpCookie,
            allowPendingMfa: true,
        });

        if (!userIdResult || userIdResult.userId !== verifiedUserId) {
            return undefined;
        }

        const verifiedAt = Date.now();
        const verifiedUser = await this.getDatabaseUser({
            userId: verifiedUserId,
            sessionStartedAt: userIdResult.sessionStartedAt,
            assumingUser: undefined,
            isSignUpCookie,
            requestHeaders,
        });
        if (!verifiedUser) {
            return undefined;
        }

        const loginHeaders = await this.createSessionHeaders({
            verifiedUser,
            userId: verifiedUserId,
            requestHeaders,
            isSignUpCookie,
            mfa: {
                state: MfaState.Verified,
                factor,
                verifiedAt,
            },
            existingUserIdResult: userIdResult,
        });

        return {
            ...loginHeaders,
            'set-cookie': mergeHeaderValues(
                loginHeaders['set-cookie'],
                trustDevice
                    ? await this.createMfaTrustCookie({
                          trust: {
                              userId: userIdResult.userId,
                              factor,
                              verifiedAt,
                          },
                          requestHeaders,
                      })
                    : undefined,
            ),
        };
    }

    /** Creates the cookie that makes the requesting browser trusted for `trust.userId`. */
    protected async createMfaTrustCookie({
        trust,
        requestHeaders,
    }: Readonly<{
        trust: Readonly<MfaTrust>;
        requestHeaders: Readonly<IncomingHttpHeaders>;
    }>) {
        if (!this.config.mfaTrustDuration) {
            throw new Error('Cannot trust a device: `mfaTrustDuration` is not configured.');
        }

        const cookieParams = await this.getCookieParams({
            isSignUpCookie: false,
            requestHeaders,
        });

        return generateMfaTrustCookie(
            await signMfaTrustToken(trust, {
                ...cookieParams.jwtParams,
                jwtDuration: this.config.mfaTrustDuration,
            }),
            {
                ...cookieParams,
                cookieDuration: this.config.mfaTrustDuration,
            },
        );
    }

    /**
     * Checks whether the requesting browser may skip the second factor for `userId`, which is the
     * case after that same user verified a second factor in it with `trustDevice` set. Call this
     * once the user's first factor passes and give the result to
     * {@link BackendAuthClient.createLoginHeaders} as `mfa`, falling back to
     * {@link MfaState.Pending}.
     *
     * @returns The MFA status to log the user in with. It keeps the original verification time, so
     *   a trusted login never extends the freshness window. `undefined` when the browser is not
     *   trusted for `userId`, or when the config has no `mfaTrustDuration`.
     */
    public async checkMfaTrust({
        requestHeaders,
        userId,
        trustRevokedAt,
    }: Readonly<{
        requestHeaders: Readonly<IncomingHttpHeaders>;
        /** The user whose first factor just passed. */
        userId: UserId;
        /**
         * Unix timestamp (in milliseconds) of when this user's trusted browsers were last revoked,
         * such as their latest password or second factor change. Trust from that moment or earlier
         * is rejected. `undefined` if they were never revoked.
         */
        trustRevokedAt: number | undefined;
    }>) {
        const token = readCookieValue({
            rawCookie: requestHeaders.cookie || '',
            resolvedCookieName: resolveCookieName({
                cookieName: AuthCookie.MfaTrust,
                cookieNameSuffix: this.config.cookieNameSuffix,
                isDev: this.config.isDev,
            }),
        });

        if (!token || !this.config.mfaTrustDuration) {
            return undefined;
        }

        const mfa = await verifyMfaTrustToken({
            token,
            expectedUserId: userId,
            jwtParams: await this.getJwtParams(),
        });

        const isTrusted =
            !!mfa &&
            (trustRevokedAt == undefined || mfa.verifiedAt > trustRevokedAt) &&
            /**
             * The token only expires after the trust duration it was issued under, which may be
             * longer than the one configured now.
             */
            isMfaFresh({
                mfa,
                maxAge: this.config.mfaTrustDuration,
            });

        return isTrusted ? mfa : undefined;
    }

    /**
     * Use these headers to make the requesting browser forget its MFA trust, so its next login owes
     * a second factor again. Logging out does not do this. Other browsers the user trusted are
     * unaffected: revoke those with `trustRevokedAt` in {@link BackendAuthClient.checkMfaTrust}.
     */
    public async clearMfaTrust({
        requestHeaders,
    }: Readonly<{
        /**
         * Passed to `generateServiceOrigin`. Only matters in dev, where cookies carry a `Domain`
         * that the clearing cookie must match.
         */
        requestHeaders: Readonly<IncomingHttpHeaders>;
    }>) {
        return {
            'set-cookie': [
                clearMfaTrustCookie(
                    await this.getCookieParams({
                        isSignUpCookie: false,
                        requestHeaders,
                    }),
                ),
            ],
        };
    }

    /**
     * Same as {@link BackendAuthClient.getSecureUser} but excludes assumed users and requires a
     * second factor verified no longer than `maxAge` ago. Use this to gate sensitive operations
     * (changing a password, deleting an account, etc.) behind a recent verification.
     */
    public async requireFreshMfa({
        requestHeaders,
        isSignUpCookie,
        allowUserAuthRefresh,
        maxAge,
    }: Readonly<
        SessionRequest & {
            maxAge: Readonly<AnyDuration>;
        }
    >) {
        const result = await this.getSecureUser({
            requestHeaders,
            isSignUpCookie,
            allowUserAuthRefresh,
        });

        return result &&
            !result.isAssumed &&
            isMfaFresh({
                mfa: result.cookieSession.mfa,
                maxAge,
            })
            ? result
            : undefined;
    }

    /** Combines `.getInsecureUser()` and `.getSecureUser()` into one method. */
    public async getInsecureOrSecureUser(params: {
        requestHeaders: IncomingHttpHeaders;
        isSignUpCookie: boolean;
        /**
         * If true, this method will generate headers to refresh the user's auth session. This
         * should likely only be done with a specific endpoint, like whatever endpoint you trigger
         * with the frontend auth client's `checkUser.performCheck` callback.
         */
        allowUserAuthRefresh: boolean;
        /** Overrides the client's already established `serviceOrigin`. */
        serviceOrigin?: string | undefined;
        /**
         * Passed to {@link BackendAuthClient.getSecureUser}. An insecure user is never one that
         * still owes a second factor.
         */
        allowPendingMfa?: boolean | undefined;
    }): Promise<
        RequireOneOrNone<{
            secureUser: GetUserResult<DatabaseUser, UserId>;
            /**
             * @deprecated This only half authenticates the user. It should only be used in
             *   circumstances where JavaScript cannot be used to attach the CSRF token header to
             *   the request (like when opening a PDF file). Use `.getSecureUser()` instead,
             *   whenever possible.
             */
            insecureUser: GetUserResult<DatabaseUser, UserId>;
        }>
    > {
        const secureUser = await this.getSecureUser(params);

        if (secureUser) {
            return {
                secureUser,
            };
        }

        // eslint-disable-next-line @typescript-eslint/no-deprecated
        const insecureUser = await this.getInsecureUser(params);

        return insecureUser
            ? {
                  insecureUser,
              }
            : {};
    }

    /**
     * @deprecated This only half authenticates the user. It should only be used in circumstances
     *   where JavaScript cannot be used to attach the CSRF token header to the request (like when
     *   opening a PDF file). Use `.getSecureUser()` instead, whenever possible.
     */
    public async getInsecureUser({
        requestHeaders,
        allowUserAuthRefresh,
    }: {
        requestHeaders: IncomingHttpHeaders;
        /**
         * If true, this method will generate headers to refresh the user's auth session. This
         * should likely only be done with a specific endpoint, like whatever endpoint you trigger
         * with the frontend auth client's `checkUser.performCheck` callback.
         */
        allowUserAuthRefresh: boolean;
    }): Promise<GetUserResult<DatabaseUser, UserId> | undefined> {
        // eslint-disable-next-line @typescript-eslint/no-deprecated
        const userIdResult = await insecureExtractUserIdFromCookieAlone<UserId>({
            headers: requestHeaders,
            jwtParams: await this.getJwtParams(),
            cookieName: AuthCookie.Auth,
            cookieNameSuffix: this.config.cookieNameSuffix,
            isDev: this.config.isDev,
        });

        if (!userIdResult || this.isPastMaxSessionDuration(userIdResult.sessionStartedAt)) {
            this.logForUser(
                {
                    user: undefined,
                    userId: undefined,
                    assumedUserParams: undefined,
                },
                'getInsecureUser: failed to extract user ID from cookie (invalid JWT, missing cookie, or second factor still owed)',
            );
            return undefined;
        }

        const user = await this.getDatabaseUser({
            isSignUpCookie: false,
            userId: userIdResult.userId,
            sessionStartedAt: userIdResult.sessionStartedAt,
            assumingUser: undefined,
            requestHeaders,
        });

        if (!user) {
            this.logForUser(
                {
                    user: undefined,
                    userId: userIdResult.userId,
                    assumedUserParams: undefined,
                },
                'getInsecureUser: user not found in database',
            );
            return undefined;
        }

        const refreshHeaders =
            allowUserAuthRefresh &&
            (await this.createCookieRefreshHeaders({
                userIdResult,
                requestHeaders,
            }));

        return {
            user,
            isAssumed: false,
            cookieSession: {
                userId: userIdResult.userId,
                sessionStartedAt: userIdResult.sessionStartedAt,
                mfa: userIdResult.mfa,
            },
            responseHeaders: refreshHeaders || {},
        };
    }
}
