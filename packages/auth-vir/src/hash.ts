import {assertWrap, check} from '@augment-vir/assert';
import {
    type AnyObject,
    isRuntimeEnv,
    mergeDefinedProperties,
    type PartialWithUndefined,
    RuntimeEnv,
    wrapInTry,
} from '@augment-vir/common';
import {argon2id, argon2Verify, type IArgon2Options} from 'hash-wasm';
import {searchParamsToObject} from 'url-vir';

/**
 * Default value for {@link HashPasswordOptions}.
 *
 * @category Internal
 */
export const defaultHashOptions: HashPasswordOptions = {
    hashLength: 32,
    iterations: 2,
    memorySize: 19_456,
    parallelism: 1,
};

/**
 * Options for {@link hashPassword}.
 *
 * @category Internal
 */
export type HashPasswordOptions = PartialWithUndefined<
    Omit<IArgon2Options, 'outputType' | 'salt' | 'password' | 'secret'>
>;

/** The only argon2 version Node's `argon2` and hash-wasm compute. */
const argon2Version = 'v=19';

enum Argon2Variant {
    Argon2d = 'argon2d',
    Argon2i = 'argon2i',
    Argon2id = 'argon2id',
}

/**
 * Node's built-in `node:crypto` when it has `argon2` (Node.js 24.7 or later). Its `argon2` runs on
 * a worker thread instead of blocking the event loop like WebAssembly does. The import path is
 * built at runtime so frontend bundlers don't try to bundle `node:crypto`.
 */
async function importNodeCrypto(): Promise<typeof import('node:crypto') | undefined> {
    const nodeCrypto =
        isRuntimeEnv(RuntimeEnv.Node) &&
        (await wrapInTry(
            async () => {
                return await import(
                    [
                        'node',
                        'crypto',
                    ].join(':')
                );
            },
            {
                fallbackValue: undefined,
            },
        ));

    if (nodeCrypto && 'argon2' in nodeCrypto) {
        return nodeCrypto;
    } else {
        return undefined;
    }
}

async function runNodeArgon2(
    nodeCrypto: Readonly<typeof import('node:crypto')>,
    ...[
        algorithm,
        parameters,
    ]: Parameters<typeof import('node:crypto').argon2Sync>
) {
    return await new Promise<Buffer>((resolve, reject) => {
        nodeCrypto.argon2(algorithm, parameters, (error, derivedKey) => {
            if (error) {
                reject(error);
            } else {
                resolve(derivedKey);
            }
        });
    });
}

/**
 * Hashes a password using the Argon2id algorithm so passwords don't need to be stored in plain
 * text. The output of this function is safe to store in a database for future credential
 * comparisons.
 *
 * @category Auth : Host
 * @returns The hashed password.
 * @see https://en.wikipedia.org/wiki/Argon2
 */
export async function hashPassword(
    password: string,
    options: HashPasswordOptions = {},
): Promise<string> {
    if (!password) {
        throw new Error('Password must be specified.');
    }

    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const nodeCrypto = await importNodeCrypto();

    if (nodeCrypto) {
        const {hashLength, iterations, memorySize, parallelism} = mergeDefinedProperties(
            defaultHashOptions,
            options,
        );
        const parameters = {
            memory: assertWrap.isDefined(memorySize),
            passes: assertWrap.isDefined(iterations),
            parallelism: assertWrap.isDefined(parallelism),
        };
        const nonce = Buffer.from(salt);
        const hash = await runNodeArgon2(nodeCrypto, Argon2Variant.Argon2id, {
            ...parameters,
            tagLength: assertWrap.isDefined(hashLength),
            message: password.normalize(),
            nonce,
        });

        return [
            '',
            Argon2Variant.Argon2id,
            argon2Version,
            `m=${parameters.memory},t=${parameters.passes},p=${parameters.parallelism}`,
            /** The PHC string format omits base64 padding, and Node always pads base64. */
            nonce.toString('base64').replaceAll('=', ''),
            hash.toString('base64').replaceAll('=', ''),
        ].join('$');
    } else {
        const hash = await argon2id(
            mergeDefinedProperties<AnyObject>(defaultHashOptions, options, {
                outputType: 'encoded',
                password: password.normalize(),
                salt,
            }) as IArgon2Options,
        );

        return assertWrap.isTruthy(hash);
    }
}

/**
 * A utility that provides more accurate string byte size than doing `string.length`.
 *
 * @category Internal
 */
export function getByteLength(input: string): number {
    return new Blob([input]).size;
}

/**
 * Checks if the given password is a match by comparing it to the previously computed and stored
 * hash.
 *
 * @category Auth : Host
 */
export async function doesPasswordMatchHash({
    password,
    hash,
}: {
    /** The password entered by the user in their login attempt. */
    password: string;
    /** The stored password hash for that user. */
    hash: string;
}): Promise<boolean> {
    if (!password) {
        throw new Error('Password must be specified.');
    }

    const nodeCrypto = await importNodeCrypto();

    if (nodeCrypto) {
        const [
            ,
            variant,
            version,
            rawParameters,
            salt,
            expectedHash,
        ] = hash.split('$');
        const {
            m: [memory] = [],
            t: [passes] = [],
            p: [parallelism] = [],
        } = searchParamsToObject(`?${rawParameters?.replaceAll(',', '&')}`);

        if (
            !check.isEnumValue(variant, Argon2Variant) ||
            version !== argon2Version ||
            !memory ||
            !passes ||
            !parallelism ||
            !salt ||
            !expectedHash
        ) {
            throw new Error('Password hash is not an argon2 PHC string.');
        }

        const expectedHashBuffer = Buffer.from(expectedHash, 'base64');

        const actualHash = await runNodeArgon2(nodeCrypto, variant, {
            message: password.normalize(),
            nonce: Buffer.from(salt, 'base64'),
            memory: Number(memory),
            passes: Number(passes),
            parallelism: Number(parallelism),
            tagLength: expectedHashBuffer.length,
        });

        return nodeCrypto.timingSafeEqual(actualHash, expectedHashBuffer);
    } else {
        return await argon2Verify({
            hash,
            password: password.normalize(),
        });
    }
}
