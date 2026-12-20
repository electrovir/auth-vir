import {toTimestamp} from 'date-vir';
import {checkWrapValidShape, type Shape} from 'object-shape-tester';
import {parseJwt, type ParseJwtParams} from '../jwt/jwt.js';

/**
 * Returns the token data only if both the JWT audience and the payload shape match.
 *
 * @category Internal
 */
export async function parseMfaToken<SpecificShape extends Shape>({
    token,
    jwtParams,
    audience,
    shape,
}: Readonly<{
    token: string;
    jwtParams: Readonly<Omit<ParseJwtParams, 'audience'>>;
    audience: string;
    shape: SpecificShape;
}>) {
    try {
        const jwt = await parseJwt(token, {
            ...jwtParams,
            audience,
        });
        /** Session clock tolerance must not extend a short-lived challenge or trust token. */
        return Date.now() < toTimestamp(jwt.jwtExpiration)
            ? checkWrapValidShape(jwt.data, shape)
            : undefined;
    } catch {
        return undefined;
    }
}
