/** Prints a newly generated set of JWT keys as JSON. This is what the `auth-vir` bin runs. */

import {createLogger, defaultLogWriters, log} from '@augment-vir/common';
import {generateNewJwtKeys} from './jwt-keys.js';

try {
    createLogger(defaultLogWriters, {
        omitColors: true,
    }).plain(JSON.stringify(await generateNewJwtKeys(), undefined, 4));
    process.exit(0);
} catch (error) {
    log.error(error);
    process.exit(1);
}
