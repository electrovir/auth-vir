<!-- cspell:words aaguid aaguids cose otplib simplewebauthn webauthn -->

# MFA Design

Design doc for MFA (passkeys, TOTP authenticator apps, email codes) in `auth-vir`, plus optional passkey-only login that skips both primary auth and any second factor.

## Status

`auth-vir` tracks and enforces where a session stands on MFA. It does not verify any factor yet: the consumer checks the TOTP code, email code, or passkey assertion with its own code, then tells `auth-vir` the result.

| Piece                                                                                  | State                                                     |
| -------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| Session MFA status in the auth cookie, pending-session gating, `markMfaVerified`       | Implemented                                               |
| Step-up freshness (`isMfaFresh`, `requireFreshMfa`)                                    | Implemented                                               |
| Trusted browsers (`trustDevice`, `checkMfaTrust`, `clearMfaTrust`)                     | Implemented                                               |
| Stateless passkey challenge tokens                                                     | Implemented                                               |
| Store interface types (`PasskeyStore`, `TotpStore`, `EmailMfaStore`, `MfaAuditStore`)  | Exported as types only. Nothing in `auth-vir` calls them. |
| Ceremony helpers (WebAuthn, TOTP, email code verification), rate limit and audit hooks | Not implemented. Sketched under "Planned" below.          |

## Goals

-   Support three MFA factors: **passkeys** (WebAuthn w/ UV), **TOTP** (authenticator apps), **email codes**.
-   Support **passkey-only login** that satisfies MFA by itself (NIST SP 800-63B §5.1.9).
-   Multiple credentials per user per factor where it matters (passkeys especially).
-   Encourage multi-passkey enrollment as the primary recovery path for passkey-only accounts.
-   Audit log of MFA-relevant events.
-   Frontend learns MFA state from backend response payloads — never decodes JWT.

## Non-goals

-   No password-on-top requirement when a passkey is registered.
-   No TOTP/SMS step after passkey login.
-   No SMS factor (email is the only out-of-band fallback).
-   No Chromium-only WebAuthn extensions (conditional UI hints, etc.).

## Architectural decisions

| Decision         | Choice                                                                                                                                                                                                                |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Persistence      | **Stateless per-factor store interfaces** — auth-vir defines `PasskeyStore`, `TotpStore`, `EmailMfaStore`, `MfaAuditStore`. Consumer implements only the factors they enable. auth-vir ships no Prisma models.        |
| Session gating   | **Extend JWT with one `mfa` claim** whose `state` is `MfaState.NotRequired`, `Pending`, or `Verified`. Single `AuthCookie.Auth` cookie used for every state; a pending session is rejected unless the caller opts in. |
| Account recovery | **Multi-passkey enrollment + consumer-side admin re-enrollment.** No auth-vir-managed recovery codes.                                                                                                                 |

## Per-factor store interfaces

Each factor has its own store interface, and so does the audit log. Consumers implement only the factors they enable. All methods may return `Promise` or sync.

| Interface       | Source                       | Holds                                                                                                        |
| --------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `PasskeyStore`  | `src/mfa/passkey-store.ts`   | Any number of passkey credentials per user. WebAuthn challenges are not stored (see "Stateless challenges"). |
| `TotpStore`     | `src/mfa/totp-store.ts`      | One consumer-encrypted TOTP secret per user.                                                                 |
| `EmailMfaStore` | `src/mfa/email-mfa-store.ts` | One in-flight hashed email code per user.                                                                    |
| `MfaAuditStore` | `src/mfa/mfa-audit.ts`       | MFA-relevant events.                                                                                         |

These are contracts for the planned ceremony helpers. Until those exist, nothing in `auth-vir` reads or writes a store, and `BackendAuthClient` takes none of them.

Check stored credentials for passkey and TOTP enrollment. Use your application’s account settings or policy for email enrollment. An `EmailMfaStore` entry exists only while a code is outstanding.

## Stateless challenges

WebAuthn challenges are NOT persisted on the server. `signPasskeyChallengeToken` / `verifyPasskeyChallengeToken` carry a `PasskeyChallenge` (`{challenge, purpose, userId}`, with `userId` omitted for usernameless authentication) in a JWT signed and encrypted with the same keys `auth-vir` uses for session cookies. The consumer:

1. At ceremony begin (register or authenticate): generate the WebAuthn options and their challenge, call `signPasskeyChallengeToken({challenge, purpose, userId}, jwtParams)` with a short `jwtDuration`, set the returned JWT as an `HttpOnly; Secure; SameSite=Strict` cookie scoped to the backend origin, and return the options in the response body.
2. At ceremony finish: read the cookie, call `verifyPasskeyChallengeToken({token, expected: {purpose, userId}, jwtParams})`, pass the challenge string it returns as `expectedChallenge` to the WebAuthn verifier, then clear the cookie on the response. It returns `undefined` for a token that is invalid, expired, or was issued for a different user or purpose.

The JWT binds the challenge to its purpose and any supplied user ID. For authentication without a username, pass `userId: undefined` when verifying the challenge. The verified credential identifies the account. Challenge tokens have their own JWT audience, separate from sessions and trusted browsers.

Challenge tokens expire at their JWT expiration without session clock tolerance. Keep `jwtDuration` short. A stateless token can be replayed until it expires. To enforce single use, atomically consume the challenge in shared storage when accepting the response.

Finish endpoints that run inside a session (registration, Flow C) require the same CSRF token check the rest of the API uses, which `auth-vir` supplies via `auth-vir-csrf`. Passkey login (Flow B) has no session and so no CSRF token: `auth-vir` has no pre-login CSRF check, so the `SameSite=Strict` challenge cookie is its only cross-site defense unless the consumer adds its own.

## Session MFA status

`JwtUserData` (in `src/jwt/user-jwt.ts`) carries one optional `mfa` claim, a `SessionMfa` (in `src/mfa/session-mfa.ts`):

```ts
type SessionMfa =
    | {state: MfaState.NotRequired}
    | {state: MfaState.Pending}
    | {state: MfaState.Verified; factor: MfaFactor; verifiedAt: number};
```

-   `NotRequired` — the user owes no second factor. Acts like a session without MFA.
-   `Pending` — primary auth passed, MFA owed before the user is "logged in".
-   `Verified` — fully authenticated. `verifiedAt` is unix milliseconds.

A cookie issued before MFA support has no `mfa` claim and reads as `NotRequired`, so nobody is forced to log in again during migration.

`BackendAuthClient` returns the status as `cookieSession.mfa` on every user result. `isMfaSatisfied[mfa.state]` says whether a state counts as signed in. Check that instead of comparing against one state.

### Pending sessions fail closed

A pending session is not signed in, and every user lookup treats it as if there were no session at all:

-   `getSecureUser`, `getInsecureOrSecureUser`, and `extractUserIdFromRequestHeaders` return nothing for it unless called with `allowPendingMfa: true`. Only set that where the second factor gets verified, or where the frontend asks whether a second factor is owed.
-   `requireFreshMfa` and the cookie-only lookups (`getInsecureUser`, `insecureExtractUserIdFromCookieAlone`) never return it.
-   It is never refreshed. The client limits its cookie and JWT to the shorter of `pendingMfaDuration` and `userSessionIdleTimeout`. Session clock tolerance does not extend pending logins.
-   It cannot assume another user, and `createExtraCookies` gets no session for it.

`createLoginHeaders` defaults to `MfaState.NotRequired` when `mfa` is omitted or `undefined`. It never inherits the status from an existing cookie. When a second factor is required, pass `MfaState.Pending` on every login path unless the factor has already been verified or the browser is trusted.

The low-level `generateSuccessfulLoginHeaders` always starts a `NotRequired` session. Use `BackendAuthClient.createLoginHeaders` for a multi-factor login.

### Upgrade every backend before issuing pending sessions

`auth-vir` versions from before MFA support ignore the `mfa` claim, so they treat a pending session as signed in. Upgrade every backend instance that shares the JWT keys with existing login calls unchanged. Enable `MfaState.Pending` only after all instances support MFA.

When enabling MFA or changing factors, invalidate earlier sessions if the new requirement must take effect immediately. In `getUserFromDatabase`, compare `sessionStartedAt` (Unix milliseconds) with the account’s last session reset. Return `undefined` for revoked sessions, including pending ones. Revoking browser trust with `trustRevokedAt` alone leaves active sessions intact.

## Login flows

### Flow A — primary auth then second factor

Pass `startNewSession: true` after checking credentials to avoid keeping a previous login’s session start and CSRF token.

```
1. consumer verifies password/magic-link → has userId
2. consumer checks its own factor storage for what the user has enrolled
3. if no factors enrolled:
     → backendAuthClient.createLoginHeaders({..., mfa: {state: MfaState.NotRequired}})
   else:
     → backendAuthClient.checkMfaTrust({requestHeaders, userId, trustRevokedAt})
       returns a verified status when this browser is trusted (see "Trusted browsers")
     → backendAuthClient.createLoginHeaders({..., mfa: trusted ?? {state: MfaState.Pending}})
     → when pending, response body includes {needsMfa: true, availableFactors: [...]}
4. frontend prompts for chosen factor
5. the verify endpoint reads the pending user with
   backendAuthClient.getSecureUser({..., allowPendingMfa: true})
   and checks the submitted factor against session.cookieSession.userId
6. consumer calls backendAuthClient.markMfaVerified({requestHeaders, verifiedUserId: session.cookieSession.userId, factor})
     → reissues the auth cookie as verified with that factor, just now
     → returns undefined when the request has no valid, CSRF-checked session,
       or when that session has outlived maxSessionDuration (the user must log in again)
```

`markMfaVerified` rechecks the session owner with `getUserFromDatabase`. The application must rate-limit attempts and verify the submitted factor first.

Every endpoint other than the ones in steps 5–6 keeps rejecting the pending session. A consumer that logs users out on every unauthenticated response must not do that for a pending session, or the pending cookie is cleared before the second factor can be submitted.

### Flow B — passkey-only login (no primary password)

```
1. frontend calls /passkey-auth-options → backend:
     → generates WebAuthn authentication options with userVerification: 'required'
     → signPasskeyChallengeToken(
           {challenge, purpose: PasskeyChallengePurpose.Authenticate},
           jwtParams,
       )
     → set returned JWT as HttpOnly passkey-challenge cookie
     → respond with {options}
2. browser does WebAuthn ceremony
3. frontend POSTs assertion to /passkey-auth-verify (with passkey-challenge cookie; no CSRF token exists before login)
4. consumer:
     → verifyPasskeyChallengeToken({
           token: cookie,
           expected: {purpose: PasskeyChallengePurpose.Authenticate, userId: undefined},
           jwtParams,
       })
       returns the challenge (or undefined → 401)
     → looks up the StoredPasskey by credentialId (or rejects an unknown credential)
     → verifies the assertion against the challenge and stored credential
     → rejects the assertion unless authenticatorData.flags.uv is set
     → uses the verified credential's userId and updates signCount and lastUsedAt
     → clear the passkey-challenge cookie on the response
5. consumer calls createLoginHeaders({
       ...,
       mfa: {state: MfaState.Verified, factor: MfaFactor.Passkey, verifiedAt: Date.now()},
   })
```

### Flow C — passkey registration (during account setup or after login)

```
1. user must already be fully signed in (getSecureUser without allowPendingMfa)
2. backend:
     → generates WebAuthn registration options, excluding
       (await passkeyStore.listForUser(userId)).map(p => p.credentialId)
     → signPasskeyChallengeToken(
           {challenge, purpose: PasskeyChallengePurpose.Register, userId},
           jwtParams,
       )
     → set returned JWT as HttpOnly passkey-challenge cookie
     → respond with {options}
3. browser navigator.credentials.create(...)
4. frontend POSTs attestation to /passkey-register-verify (with passkey-challenge cookie + CSRF token)
5. consumer:
     → verifyPasskeyChallengeToken({
           token: cookie,
           expected: {purpose: PasskeyChallengePurpose.Register, userId},
           jwtParams,
       })
       returns the challenge (or undefined → 401)
     → verifies the attestation against that challenge (or accepts 'none' depending on policy)
       → REJECTS if !uv
       → persists the NewPasskey via passkeyStore.add
     → clear the passkey-challenge cookie on the response
6. if this is the user's only passkey, recommend (UI-side) registering a second
   passkey before they lose access to the first device.
```

## Step-up freshness

`requireFreshMfa({requestHeaders, isSignUpCookie, allowUserAuthRefresh, maxAge})` is `getSecureUser` that only returns users who verified a second factor no longer than `maxAge` ago. Use it to gate sensitive operations (change password, delete account). `isMfaFresh({mfa, maxAge})` is the check behind it. A session with no verified factor is never fresh. This check never returns an assumed user.

To step up, verify a factor again and call `markMfaVerified`: it marks any session as verified just now, whether it was pending, already verified, or owed no second factor.

## Trusted browsers

A user can skip the second factor on a browser they already verified one in.

1. Set `mfaTrustDuration` on the `BackendAuthClient` config. Without it, no browser is ever trusted and `trustDevice` throws.
2. When the user ticks "trust this browser", call `markMfaVerified({..., trustDevice: true})`. It also sets an `HttpOnly; SameSite=Strict` trust cookie (`auth-vir-mfa-trust`, which outside of dev is `Secure` and gets the `__Host-` prefix) holding a JWT of `{userId, factor, verifiedAt}`.
3. At the next login, after the first factor passes, call `checkMfaTrust({requestHeaders, userId, trustRevokedAt})` and log the user in with the status it returns, falling back to `{state: MfaState.Pending}`.

Rules that keep this from weakening MFA:

-   **Bound to one user.** Trust issued to one user is rejected for any other.
-   **Not a new verification.** The returned status keeps the original `verifiedAt`, so a trusted login only passes `requireFreshMfa` while that original verification is still within `maxAge`.
-   **Revocable.** The cookie is stateless, so the consumer stores one timestamp per user and passes it as `trustRevokedAt`. Trust from that moment or earlier is rejected. Bump it when the user changes their password or second factors.
-   **Follows the current config.** Trust older than the `mfaTrustDuration` configured now is rejected, even if its token was issued under a longer one.
-   **Own JWT audience.** A session JWT or challenge token is never accepted as a trust token, or the other way around.

`clearMfaTrust` makes the requesting browser forget its trust. Logging out does not. A stolen trust cookie skips the second factor (not the first) until it expires or is revoked.

A login request that arrives from another site, such as an identity provider posting back to an SSO callback, does not carry the trust cookie, because it is `SameSite=Strict`. `checkMfaTrust` returns `undefined` for that request.

## Planned: ceremony helpers

None of these exist yet. Until they do, the consumer verifies factors with its own code. All pure (stateless). Consumer wires them to the per-factor stores.

```ts
// WebAuthn registration
export function generatePasskeyRegistrationOptions(params: {
    userId: string | number;
    userName: string;
    existingCredentialIds: ReadonlyArray<string>;
    rpId: string;
    rpName: string;
}): {
    options: PublicKeyCredentialCreationOptionsJSON;
    challenge: string;
};

export async function verifyPasskeyRegistration(params: {
    clientResponse: RegistrationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    rpId: string;
}): Promise<{
    credentialId: string;
    publicKey: string;
    signCount: number;
    transports: NewPasskey['transports'];
    aaguid: string;
    uvVerified: true; // throws if not
}>;

// WebAuthn authentication
export function generatePasskeyAuthenticationOptions(params: {
    rpId: string;
    allowedCredentialIds: ReadonlyArray<string> | undefined; // undefined = usernameless
}): {
    options: PublicKeyCredentialRequestOptionsJSON;
    challenge: string;
};

export async function verifyPasskeyAuthentication(params: {
    clientResponse: AuthenticationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    rpId: string;
    storedCredential: SelectFrom<StoredPasskey, {publicKey: true; signCount: true}>;
}): Promise<{
    newSignCount: number;
    uvVerified: true; // throws if !uv
}>;

// TOTP
export function generateTotpSecret(): {
    plaintextSecret: string;
    provisioningUri: (params: {accountName: string; issuer: string}) => string;
};

export function verifyTotpCode(params: {
    plaintextSecret: string;
    providedCode: string;
    window?: number; // default ±1 step
}): boolean;

// Email codes
export function generateEmailMfaCode(): {
    plaintextCode: string; // send via email
    record: EmailCodeRecord; // store
};

export function verifyEmailMfaCode(params: {
    providedCode: string;
    storedRecord: EmailCodeRecord;
    maxAttempts: number;
}): {ok: true} | {ok: false; reason: 'expired' | 'wrong' | 'too-many-attempts'};
```

Encryption of TOTP secrets is the consumer's responsibility (they hold the KEK); auth-vir takes a plaintext secret and returns a verification result. Hashing of email codes is done by auth-vir using a fast hash (e.g. SHA-256 keyed with a consumer-provided pepper) — short-lived / high-entropy, so no bcrypt-style work factor.

## Planned: `BackendAuthClient` config additions

The planned ceremony helpers add the following optional fields to `BackendAuthClientConfig`.

```ts
PartialWithUndefined<{
    passkeys: PasskeyStore<UserId>;
    totp: TotpStore<UserId>;
    emailMfa: EmailMfaStore<UserId> & {
        /**
         * Sends the freshly generated plaintext code to the user's email. auth-vir generates +
         * hashes the code, persists the hash via the store, and hands the plaintext to this
         * callback. auth-vir never reads emails.
         */
        sendEmailCode: (params: {
            userId: UserId;
            plaintextCode: string;
            expiresAt: string;
        }) => MaybePromise<void>;
    };
    audit: MfaAuditStore<UserId>;
    /**
     * Called before every MFA verification attempt. Return `false` to reject the attempt without
     * invoking the underlying verifier. Consumer owns the storage (Redis, in-memory, etc.). When
     * rejected, the ceremony helper throws RateLimitedError and audit.log fires with outcome:
     * 'rate-limited'.
     */
    checkRateLimit: (params: {
        userId: UserId | undefined; // undefined for usernameless passkey auth
        factor: MfaFactor;
        ip: string | undefined;
    }) => MaybePromise<boolean>;
}>;
```

Rate limiting reliability: auth-vir cannot reliably rate-limit on its own because it has no shared store across instances. The callback delegates to whatever the consumer already has (Redis, durable object, in-process LRU). The ceremony helpers will call it on every verify attempt, and a `false` short-circuits before any expensive crypto. Until then, the consumer rate-limits its own verify endpoints.

## Planned: library choices

| Need     | Recommended                       | Why                                                    |
| -------- | --------------------------------- | ------------------------------------------------------ |
| WebAuthn | `@simplewebauthn/server`          | Most widely used, well-maintained, ESM, no native deps |
| TOTP     | `otplib`                          | Mature, ESM-compatible, RFC 6238 compliant             |
| Hashing  | reuse `hash-wasm` (already a dep) | No new dep                                             |

Both new deps are permissive license, pure JS, small dep trees. Confirm exact versions during implementation.

WebAuthn verifies a public-key signature from the authenticator, and the algorithms passkey authenticators sign with (ES256, RS256, EdDSA) are all classical public-key cryptography. TOTP and email codes only need symmetric primitives.

## Reference Prisma schema fragment

For consumers to copy into their own `schema.prisma`. Not enforced by auth-vir.

```prisma
model Passkey {
    id            String    @id @default(cuid(2))
    createdAt     DateTime  @default(now())
    updatedAt     DateTime  @default(now()) @updatedAt
    deactivatedAt DateTime?

    credentialId String  @unique
    publicKey    String
    signCount    Int     @default(0)
    transports   String[]
    aaguid       String
    label        String
    lastUsedAt   DateTime?

    userId String
    user   User   @relation(fields: [userId], references: [id])

    @@index([userId])
}

model TotpSecret {
    id        String   @id @default(cuid(2))
    createdAt DateTime @default(now())
    updatedAt DateTime @default(now()) @updatedAt

    ciphertext String
    iv         String
    keyVersion Int

    userId String @unique
    user   User   @relation(fields: [userId], references: [id])
}

model EmailMfaCode {
    id        String   @id @default(cuid(2))
    createdAt DateTime @default(now())
    updatedAt DateTime @default(now()) @updatedAt

    codeHash  String
    issuedAt  DateTime
    expiresAt DateTime
    attempts  Int      @default(0)

    userId String @unique
    user   User   @relation(fields: [userId], references: [id])
}

model MfaAuditEvent {
    id         String   @id @default(cuid(2))
    occurredAt DateTime @default(now())

    type         String
    factor       String?
    credentialId String?
    aaguid       String?
    uvFlag       Boolean?
    outcome      String
    failureReason String?
    ip           String?
    userAgent    String?

    userId String?
    user   User?  @relation(fields: [userId], references: [id])

    @@index([userId, occurredAt])
    @@index([type, occurredAt])
}
```

## Resolutions

| #   | Question                     | Resolution                                                                                                                                                                                                                                                                                             |
| --- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | One interface vs. per-factor | **Per-factor.** `PasskeyStore`, `TotpStore`, `EmailMfaStore`, `MfaAuditStore`. WebAuthn challenges are not stored at all (see "Stateless challenges"). The application determines email enrollment independently of outstanding codes.                                                                 |
| 2   | Recovery codes               | **Dropped entirely.** NIST §6.1.2 requires recovery to be no weaker than primary auth, not recovery codes specifically. auth-vir pushes "register a second passkey" via UX guidance + lets consumers build admin-mediated re-enrollment with their own tools. Audit log records all enrollment events. |
| 3   | Email code transport         | **`sendEmailCode` callback** on the planned `emailMfa` config block. auth-vir will generate + hash + persist, then hand plaintext to the callback.                                                                                                                                                     |
| 4   | Step-up freshness            | **`isMfaFresh` helper + `requireFreshMfa` wrapper** on `BackendAuthClient`. Consumer picks `maxAge`.                                                                                                                                                                                                   |
| 5   | Backwards compat             | **Missing `mfa` claim → `MfaState.NotRequired`.** No forced re-login during migration.                                                                                                                                                                                                                 |
| 6   | AAGUID allow/deny            | **Out of scope for v1.** May add an `allowedAaguids?: ReadonlyArray<string>` config field later without breaking existing setups.                                                                                                                                                                      |
| 7   | Conditional UI / autofill    | **Frontend-only concern, documented.** `mediation: 'conditional'` is set client-side on `navigator.credentials.get()`; the backend doesn't change. Docs will recommend it for the username field UX.                                                                                                   |
| 8   | Rate limiting                | **`checkRateLimit` callback** in the planned config. The ceremony helpers will call it before every verify. The consumer owns the storage. Rejected attempts have the audit outcome `rate-limited`.                                                                                                    |

### Frontend notes — conditional UI

For passkey-only login, set `mediation: 'conditional'` in `navigator.credentials.get()` after rendering a username `<input>` with `autocomplete="username webauthn"`. The browser surfaces matching passkeys in the autofill dropdown. This is purely client-side and uses the same authentication options endpoint as the explicit button flow. Cross-browser support: Chrome 108+, Safari 16+, Firefox 122+, Edge 108+.

## Implementation phasing

Each phase is shippable. Phase 1 is implemented.

1. **Foundations** — the `mfa` JWT claim, pending-session gating, store-interface type exports, `markMfaVerified`, `isMfaFresh` / `requireFreshMfa`, trusted browsers, stateless passkey challenge tokens.
2. **Passkey factor + passkey-only login** — the load-bearing one, since it's the only factor with the "skip MFA" path. Includes multi-passkey UX guidance in docs.
3. **TOTP factor** — generation, QR provisioning, verify.
4. **Email factor** — generation, hashing, `sendEmailCode` wiring, verify.
5. **Rate limit and audit log sweep** — `checkRateLimit` before every verify and `MfaAuditStore` emissions at every relevant point. Could land alongside each phase but easier to audit (heh) as a final sweep across all factors.

## Out of scope for v1

-   SMS factor.
-   WebAuthn AAGUID allowlist / attestation policy enforcement.
-   Admin-mediated re-enrollment UI (consumer builds; auth-vir provides primitives via `passkeyStore.add` + `audit.log`).
-   Recovery codes (resolved out — see Resolutions #2).
-   Cross-device passkey sync UX hints beyond what the browser exposes.
