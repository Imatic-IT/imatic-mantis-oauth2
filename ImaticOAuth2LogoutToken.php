<?php
/**
 * ImaticOAuth2LogoutToken — validation of an OIDC Back-Channel Logout token.
 *
 * https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation
 *
 * Unlike the ID token, which the plugin fetches itself from the provider's
 * token endpoint, a logout token arrives in a request anybody on the network
 * can make. Its signature is therefore the only thing that proves it comes
 * from the provider, and nothing here trusts a claim before it is verified.
 *
 * Has no Mantis dependencies, so it can be exercised from the PHP CLI.
 */
class ImaticOAuth2LogoutToken {

    public const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /** Signature algorithms accepted — asymmetric only, never "none" or HS*. */
    private const ALGORITHMS = [
        'RS256' => OPENSSL_ALGO_SHA256,
        'RS384' => OPENSSL_ALGO_SHA384,
        'RS512' => OPENSSL_ALGO_SHA512,
    ];

    /** A logout token older than this is refused, in seconds (limits replay). */
    private const MAX_TOKEN_AGE = 300;

    /** Tolerated clock difference between the provider and this server, in seconds. */
    private const LEEWAY = 60;

    /**
     * Split a compact JWS into its parts. Nothing is verified yet.
     *
     * @return array{header: array, claims: array, signed: string, signature: string}
     * @throws RuntimeException
     */
    public static function decode(string $jwt): array {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new RuntimeException('logout_token is not a signed JWT');
        }

        $header    = json_decode(self::base64UrlDecode($parts[0]), true);
        $claims    = json_decode(self::base64UrlDecode($parts[1]), true);
        $signature = self::base64UrlDecode($parts[2]);

        if (!is_array($header) || !is_array($claims) || $signature === '') {
            throw new RuntimeException('logout_token cannot be decoded');
        }

        return [
            'header'    => $header,
            'claims'    => $claims,
            'signed'    => $parts[0] . '.' . $parts[1],
            'signature' => $signature,
        ];
    }

    /**
     * Check the claims of a logout token. Needs no network access, so it runs
     * before the provider's keys are fetched.
     *
     * @param array    $claims   Token payload.
     * @param string[] $issuers  Accepted "iss" values.
     * @param string   $clientId This client; must be in "aud".
     * @param int      $now      Current Unix time.
     * @throws RuntimeException
     */
    public static function assertClaims(array $claims, array $issuers, string $clientId, int $now): void {
        if (!isset($claims['iss']) || !in_array($claims['iss'], $issuers, true)) {
            throw new RuntimeException('logout_token has an unexpected issuer');
        }

        $audience = (array)($claims['aud'] ?? []);
        if (!in_array($clientId, $audience, true)) {
            throw new RuntimeException('logout_token is not meant for this client');
        }

        if (!isset($claims['iat']) || !is_numeric($claims['iat'])) {
            throw new RuntimeException('logout_token has no iat');
        }
        $issuedAt = (int)$claims['iat'];
        if ($issuedAt > $now + self::LEEWAY || $issuedAt < $now - self::MAX_TOKEN_AGE - self::LEEWAY) {
            throw new RuntimeException('logout_token is too old or issued in the future');
        }

        if (isset($claims['exp']) && (!is_numeric($claims['exp']) || (int)$claims['exp'] < $now - self::LEEWAY)) {
            throw new RuntimeException('logout_token has expired');
        }

        if (!isset($claims['events']) || !is_array($claims['events'])
            || !array_key_exists(self::EVENT, $claims['events'])) {
            throw new RuntimeException('logout_token is not a back-channel logout event');
        }

        // The specification forbids a nonce, so that an ID token can never be
        // passed off as a logout token.
        if (array_key_exists('nonce', $claims)) {
            throw new RuntimeException('logout_token must not contain a nonce');
        }

        // Mantis keeps no provider session id, so the user has to be named.
        if (!isset($claims['sub']) || !is_string($claims['sub']) || $claims['sub'] === '') {
            throw new RuntimeException('logout_token has no sub (sid-only tokens are not supported)');
        }
    }

    /**
     * Verify the token's signature against the provider's JWKS.
     *
     * @param array  $header    Decoded JOSE header.
     * @param string $signed    The signing input: "<header>.<payload>" as received.
     * @param string $signature Raw signature bytes.
     * @param array  $jwks      Decoded JWKS document ("keys" => [...]).
     * @throws RuntimeException
     */
    public static function assertSignature(array $header, string $signed, string $signature, array $jwks): void {
        $alg = $header['alg'] ?? '';
        if (!is_string($alg) || !isset(self::ALGORITHMS[$alg])) {
            throw new RuntimeException('logout_token uses an unsupported signature algorithm');
        }

        foreach (self::candidateKeys($header, $jwks) as $jwk) {
            $key = openssl_pkey_get_public(self::jwkToPem($jwk));
            if ($key === false) {
                continue;
            }
            if (openssl_verify($signed, $signature, $key, self::ALGORITHMS[$alg]) === 1) {
                return;
            }
        }

        throw new RuntimeException('logout_token signature cannot be verified');
    }

    /**
     * RSA signing keys of the JWKS that may have signed the token: the one
     * named by the header's "kid", or all of them when the token names none.
     */
    private static function candidateKeys(array $header, array $jwks): array {
        $kid  = $header['kid'] ?? null;
        $keys = [];

        foreach ((array)($jwks['keys'] ?? []) as $jwk) {
            if (!is_array($jwk) || ($jwk['kty'] ?? '') !== 'RSA' || empty($jwk['n']) || empty($jwk['e'])) {
                continue;
            }
            if (isset($jwk['use']) && $jwk['use'] !== 'sig') {
                continue;
            }
            if ($kid !== null && ($jwk['kid'] ?? null) !== $kid) {
                continue;
            }
            $keys[] = $jwk;
        }
        return $keys;
    }

    /**
     * Convert an RSA public JWK (base64url "n" and "e") to a PEM
     * SubjectPublicKeyInfo, the form openssl_pkey_get_public() reads.
     */
    public static function jwkToPem(array $jwk): string {
        $rsaPublicKey = self::derSequence(
            self::derInteger(self::base64UrlDecode($jwk['n']))
            . self::derInteger(self::base64UrlDecode($jwk['e']))
        );

        // AlgorithmIdentifier: OID 1.2.840.113549.1.1.1 (rsaEncryption) + NULL
        $algorithm = self::derSequence("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");

        // BIT STRING: leading 0x00 = no unused bits
        $bitString = "\x03" . self::derLength(strlen($rsaPublicKey) + 1) . "\x00" . $rsaPublicKey;

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode(self::derSequence($algorithm . $bitString)), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    private static function derSequence(string $content): string {
        return "\x30" . self::derLength(strlen($content)) . $content;
    }

    private static function derInteger(string $bytes): string {
        $bytes = ltrim($bytes, "\x00");
        // A set high bit would make the INTEGER negative.
        if ($bytes === '' || (ord($bytes[0]) & 0x80)) {
            $bytes = "\x00" . $bytes;
        }
        return "\x02" . self::derLength(strlen($bytes)) . $bytes;
    }

    private static function derLength(int $length): string {
        if ($length < 0x80) {
            return chr($length);
        }
        $bytes = ltrim(pack('N', $length), "\x00");
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function base64UrlDecode(string $value): string {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        return $decoded === false ? '' : $decoded;
    }
}
