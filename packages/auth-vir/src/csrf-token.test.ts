/* eslint-disable unicorn/no-document-cookie */

import {assert, assertWrap} from '@augment-vir/assert';
import {describe, it} from '@augment-vir/test';
import {generateCsrfToken, getCurrentCsrfToken} from './csrf-token.js';
import {clearCsrfCookieInBrowser, simulateCsrfCookie} from './csrf-token.mock.js';

describe(getCurrentCsrfToken.name, () => {
    it('can store and retrieve a CSRF token', () => {
        clearCsrfCookieInBrowser();
        const mockCsrfToken = generateCsrfToken();

        simulateCsrfCookie(mockCsrfToken);

        assert.strictEquals(getCurrentCsrfToken(), mockCsrfToken);

        clearCsrfCookieInBrowser();

        assert.isUndefined(getCurrentCsrfToken());
    });
    it('ignores cookies whose names only contain the CSRF cookie name', () => {
        clearCsrfCookieInBrowser();
        const lookAlikeCookies = [
            'oauth-vir-csrf=bad',
            'pref=auth-vir-csrf=bad',
        ];
        lookAlikeCookies.forEach((cookie) => {
            globalThis.document.cookie = `${cookie}; Path=/`;
        });
        const tokenWithOnlyLookAlikes = getCurrentCsrfToken();
        const mockCsrfToken = generateCsrfToken();
        simulateCsrfCookie(mockCsrfToken);
        const tokenWithRealCookie = getCurrentCsrfToken();

        clearCsrfCookieInBrowser();
        lookAlikeCookies.forEach((cookie) => {
            globalThis.document.cookie = `${assertWrap.isTruthy(cookie.split('=')[0])}=; Path=/; Max-Age=0`;
        });

        assert.deepEquals(
            [
                tokenWithOnlyLookAlikes,
                tokenWithRealCookie,
            ],
            [
                undefined,
                mockCsrfToken,
            ],
        );
    });
    it('uses prefix to generate header name', () => {
        clearCsrfCookieInBrowser();
        const mockCsrfToken = generateCsrfToken();

        simulateCsrfCookie(mockCsrfToken);

        assert.strictEquals(getCurrentCsrfToken(), mockCsrfToken);

        clearCsrfCookieInBrowser();

        assert.isUndefined(getCurrentCsrfToken());
    });
});
