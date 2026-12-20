import {type MaybePromise} from '@augment-vir/common';
import {type IncomingHttpHeaders} from 'node:http';
import {type BackendAuthClient, MfaFactor, MfaState} from '../index.js';

type LoginUser = {id: string | number};

type LoginRequest<User extends LoginUser> = Readonly<{
    client: Pick<
        BackendAuthClient<User, User['id']>,
        'checkMfaTrust' | 'createLoginHeaders' | 'getSecureUser' | 'markMfaVerified'
    >;
    requestHeaders: Readonly<IncomingHttpHeaders>;
}>;

/** Call after checking the password for a user enrolled in TOTP. */
export async function startLogin<User extends LoginUser>({
    client,
    requestHeaders,
    userId,
    trustRevokedAt,
}: LoginRequest<User> &
    Readonly<{
        userId: User['id'];
        trustRevokedAt: number | undefined;
    }>) {
    const trusted = await client.checkMfaTrust({
        requestHeaders,
        userId,
        trustRevokedAt,
    });

    return {
        needsMfa: !trusted,
        responseHeaders: await client.createLoginHeaders({
            requestHeaders,
            userId,
            startNewSession: true,
            mfa: trusted ?? {
                state: MfaState.Pending,
            },
        }),
    };
}

/** Only the verification endpoint accepts a pending session. */
export async function finishLogin<User extends LoginUser>({
    client,
    requestHeaders,
    verifySubmittedTotp,
    trustDevice,
}: LoginRequest<User> &
    Readonly<{
        verifySubmittedTotp: (userId: User['id']) => MaybePromise<boolean>;
        trustDevice: boolean;
    }>) {
    const session = await client.getSecureUser({
        requestHeaders,
        allowPendingMfa: true,
    });

    if (session?.cookieSession.mfa.state !== MfaState.Pending) {
        throw new Error('No pending login.');
    } else if (!(await verifySubmittedTotp(session.cookieSession.userId))) {
        throw new Error('Invalid code.');
    }

    const responseHeaders = await client.markMfaVerified({
        requestHeaders,
        verifiedUserId: session.cookieSession.userId,
        factor: MfaFactor.Totp,
        trustDevice,
    });
    if (!responseHeaders) {
        throw new Error('Sign in again.');
    }
    return responseHeaders;
}
