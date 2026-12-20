import {assert} from '@augment-vir/assert';
import {describe, it} from '@augment-vir/test';
import {type AnyDuration, calculateRelativeDate, getNowInUtcTimezone, toTimestamp} from 'date-vir';
import {isMfaFresh} from './is-mfa-fresh.js';
import {MfaFactor} from './mfa-factor.js';
import {MfaState, type SessionMfa} from './session-mfa.js';

function createVerifiedMfa(offset: Readonly<AnyDuration>) {
    const now = getNowInUtcTimezone();

    return {
        now,
        mfa: {
            state: MfaState.Verified,
            factor: MfaFactor.Totp,
            verifiedAt: toTimestamp(calculateRelativeDate(now, offset)),
        } satisfies SessionMfa,
    };
}

describe(isMfaFresh.name, () => {
    it('accepts a factor verified within maxAge', () => {
        assert.isTrue(
            isMfaFresh({
                ...createVerifiedMfa({
                    minutes: -1,
                }),
                maxAge: {
                    minutes: 5,
                },
            }),
        );
    });
    it('rejects a factor verified longer than maxAge ago', () => {
        assert.isFalse(
            isMfaFresh({
                ...createVerifiedMfa({
                    minutes: -10,
                }),
                maxAge: {
                    minutes: 5,
                },
            }),
        );
    });
    it('accepts the exact age limit and rejects future verification', () => {
        assert.deepEquals(
            [
                {
                    minutes: -5,
                },
                {
                    milliseconds: 1,
                },
            ].map((offset) => {
                return isMfaFresh({
                    ...createVerifiedMfa(offset),
                    maxAge: {
                        minutes: 5,
                    },
                });
            }),
            [
                true,
                false,
            ],
        );
    });
    it('defaults now to the current time', () => {
        assert.deepEquals(
            [
                {
                    minutes: -1,
                },
                {
                    minutes: -10,
                },
            ].map((offset) => {
                return isMfaFresh({
                    mfa: createVerifiedMfa(offset).mfa,
                    maxAge: {
                        minutes: 5,
                    },
                });
            }),
            [
                true,
                false,
            ],
        );
    });
    it('rejects sessions with no verified factor', () => {
        const unverifiedSessions: ReadonlyArray<SessionMfa> = [
            {
                state: MfaState.NotRequired,
            },
            {
                state: MfaState.Pending,
            },
        ];

        assert.deepEquals(
            unverifiedSessions.map((mfa) => {
                return isMfaFresh({
                    mfa,
                    maxAge: {
                        days: 400,
                    },
                });
            }),
            [
                false,
                false,
            ],
        );
    });
});
