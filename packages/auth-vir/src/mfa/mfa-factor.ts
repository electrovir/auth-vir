/**
 * MFA factors supported by auth-vir.
 *
 * @category MFA
 */
export enum MfaFactor {
    Passkey = 'passkey',
    Totp = 'totp',
    Email = 'email',
}
