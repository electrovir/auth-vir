import {type PartialWithUndefined} from '@augment-vir/common';
import {
    type AnyDuration,
    convertDuration,
    type FullDate,
    getNowInUtcTimezone,
    toTimestamp,
    type UtcTimezone,
} from 'date-vir';
import {MfaState, type SessionMfa} from './session-mfa.js';

/**
 * Checks that a second factor was verified no longer than `maxAge` ago, for gating sensitive
 * operations behind a recent verification. A session with no verified factor is never fresh.
 *
 * @category MFA
 */
export function isMfaFresh({
    mfa,
    maxAge,
    now = getNowInUtcTimezone(),
}: Readonly<
    {
        mfa: Readonly<SessionMfa>;
        maxAge: Readonly<AnyDuration>;
    } & PartialWithUndefined<{
        /** @default getNowInUtcTimezone() */
        now: Readonly<FullDate<UtcTimezone>>;
    }>
>) {
    if (mfa.state !== MfaState.Verified) {
        return false;
    }

    const age = {
        milliseconds: toTimestamp(now) - mfa.verifiedAt,
    } as const satisfies AnyDuration;
    return (
        age.milliseconds >= 0 &&
        age.milliseconds <=
            convertDuration(maxAge, {
                milliseconds: true,
            }).milliseconds
    );
}
