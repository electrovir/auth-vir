import {assert} from '@augment-vir/assert';
import {randomString} from '@augment-vir/common';
import {describe, it, itCases} from '@augment-vir/test';
import {argon2d, argon2i, argon2id, argon2Verify, type IArgon2Options} from 'hash-wasm';
import {doesPasswordMatchHash, hashPassword} from './hash.js';

async function assertPasswordMatch({password, hash}: {password: string; hash: string}) {
    assert.isTrue(
        await doesPasswordMatchHash({
            password,
            hash,
        }),
    );
    assert.isFalse(
        await doesPasswordMatchHash({
            password: password + 'a',
            hash,
        }),
    );
}

function hashWithWasm(
    argon2: typeof argon2id,
    options: Readonly<Pick<IArgon2Options, 'password'>> & Partial<IArgon2Options>,
) {
    return argon2({
        hashLength: 32,
        iterations: 2,
        memorySize: 19_456,
        parallelism: 1,
        salt: globalThis.crypto.getRandomValues(new Uint8Array(16)),
        ...options,
        outputType: 'encoded',
    });
}

/**
 * Counts how many times the event loop gets to run other work before `done` settles. Recursive, so
 * it needs an explicit return type.
 */
async function countEventLoopTurns(done: Promise<unknown>, count = 0): Promise<number> {
    const isDone = await Promise.race([
        done.then(() => {
            return true;
        }),
        new Promise<boolean>((resolve) => {
            setImmediate(() => {
                resolve(false);
            });
        }),
    ]);

    return isDone ? count : await countEventLoopTurns(done, count + 1);
}

/** A well-formed PHC string split on `$`. Each malformed case below breaks one field. */
const validHashParts = [
    '',
    'argon2id',
    'v=19',
    'm=19456,t=2,p=1',
    'c2FsdA',
    'aGFzaA',
];

describe(hashPassword.name, () => {
    it('writes a hash the WebAssembly version accepts', async () => {
        const password = randomString();
        const hash = await hashPassword(password);

        assert.isTrue(
            await argon2Verify({
                password,
                hash,
            }),
        );
        assert.isFalse(
            await argon2Verify({
                password: password + 'a',
                hash,
            }),
        );
    });
    it('writes the given options into the hash', async () => {
        const password = randomString();
        const hash = await hashPassword(password, {
            hashLength: 48,
            iterations: 3,
            memorySize: 8192,
            parallelism: 2,
        });

        assert.isTrue(hash.startsWith('$argon2id$v=19$m=8192,t=3,p=2$'));
        assert.isTrue(
            await argon2Verify({
                password,
                hash,
            }),
        );
        await assertPasswordMatch({
            password,
            hash,
        });
    });
    it('does not block the event loop while hashing', async () => {
        /** WebAssembly argon2 blocks the whole hash, so it lets zero turns through. */
        assert.isAbove(await countEventLoopTurns(hashPassword(randomString())), 10);
    });
    it('salts each hash differently', async () => {
        const password = randomString();

        assert.notStrictEquals(await hashPassword(password), await hashPassword(password));
    });
    it('rejects an empty password', async () => {
        await assert.throws(hashPassword(''), {
            matchMessage: 'Password must be specified',
        });
    });
    it('matches the same password in a different Unicode normalization', async () => {
        const composed = 'café'.normalize('NFC');
        const decomposed = composed.normalize('NFD');

        const hash = await hashPassword(composed);

        assert.isTrue(
            await doesPasswordMatchHash({
                password: decomposed,
                hash,
            }),
        );
        assert.isTrue(
            await argon2Verify({
                password: decomposed.normalize(),
                hash,
            }),
        );
    });
});

describe(doesPasswordMatchHash.name, () => {
    it('accepts an argon2id hash the WebAssembly version wrote', async () => {
        const password = randomString();

        await assertPasswordMatch({
            password,
            hash: await hashWithWasm(argon2id, {
                password,
            }),
        });
    });
    it('accepts an argon2i hash', async () => {
        const password = randomString();

        await assertPasswordMatch({
            password,
            hash: await hashWithWasm(argon2i, {
                password,
            }),
        });
    });
    it('accepts an argon2d hash', async () => {
        const password = randomString();

        await assertPasswordMatch({
            password,
            hash: await hashWithWasm(argon2d, {
                password,
            }),
        });
    });
    it('accepts a hash with non-default parameters and hash length', async () => {
        const password = randomString();

        await assertPasswordMatch({
            password,
            hash: await hashWithWasm(argon2id, {
                password,
                hashLength: 64,
                iterations: 1,
                memorySize: 4096,
                parallelism: 4,
            }),
        });
    });

    it('rejects an empty password', async () => {
        await assert.throws(
            doesPasswordMatchHash({
                password: '',
                hash: await hashWithWasm(argon2id, {
                    password: 'password',
                }),
            }),
            {
                matchMessage: 'Password must be specified',
            },
        );
    });

    itCases(
        async (hash: string) => {
            return await doesPasswordMatchHash({
                password: 'password',
                hash,
            });
        },
        [
            {
                it: 'rejects a hash that is not a PHC string',
                input: 'not a hash',
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
            {
                it: 'rejects an unknown variant',
                input: validHashParts.with(1, 'argon2x').join('$'),
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
            {
                it: 'rejects an unsupported version',
                input: validHashParts.with(2, 'v=16').join('$'),
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
            {
                it: 'rejects a missing memory parameter',
                input: validHashParts.with(3, 't=2,p=1').join('$'),
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
            {
                it: 'rejects a missing iterations parameter',
                input: validHashParts.with(3, 'm=19456,p=1').join('$'),
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
            {
                it: 'rejects a missing parallelism parameter',
                input: validHashParts.with(3, 'm=19456,t=2').join('$'),
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
            {
                it: 'rejects a missing salt',
                input: validHashParts.with(4, '').join('$'),
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
            {
                it: 'rejects a missing hash',
                input: validHashParts.slice(0, 5).join('$'),
                throws: {
                    matchMessage: 'not an argon2 PHC string',
                },
            },
        ],
    );
});
