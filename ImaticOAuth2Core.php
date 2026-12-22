<?php
/**
 * ImaticOAuth2Core — OIDC discovery, token exchange, and user resolution.
 *
 * Requires allow_url_fopen = On in php.ini (used by discoverEndpoints and exchangeCode).
 */
class ImaticOAuth2Core {

    private const SESSION_STATE    = 'oauth2_state';
    private const SESSION_VERIFIER = 'oauth2_code_verifier';
    private const SESSION_PROVIDER = 'oauth2_provider';
    private const SESSION_RETURN   = 'oauth2_return';
    private const SESSION_MAX_AGE  = 'oauth2_max_age';

    /** Tolerated clock difference between the provider and this server, in seconds. */
    private const AUTH_TIME_LEEWAY = 60;

    public static function getEnabledProviders(): array {
        static $cache = null;
        if ($cache === null) {
            $configured = config_get_global('imatic_oauth2_providers', []);
            $cache = array_filter($configured, fn($p) => !empty($p['enabled']));
        }
        return $cache;
    }

    public static function getProviderConfig(string $providerKey): array {
        $providers = self::getEnabledProviders();
        if (!isset($providers[$providerKey])) {
            trigger_error('ImaticOAuth2: unknown or disabled provider: ' . $providerKey, E_USER_ERROR);
        }
        return $providers[$providerKey];
    }

    public static function discoverEndpoints(string $discoveryUrl): array {
        static $cache = [];
        if (!isset($cache[$discoveryUrl])) {
            $json = @file_get_contents($discoveryUrl);
            if ($json === false) {
                trigger_error('ImaticOAuth2: cannot fetch discovery URL: ' . $discoveryUrl, E_USER_ERROR);
            }
            $cache[$discoveryUrl] = json_decode($json, true) ?: [];
        }
        return $cache[$discoveryUrl];
    }

    public static function getEndSessionUrl(string $providerKey): string {
        $provider  = self::getProviderConfig($providerKey);
        $endpoints = self::discoverEndpoints($provider['discovery_url']);

        $url = $endpoints['end_session_endpoint']
            ?? (preg_replace('#/\.well-known/openid-configuration$#', '', $provider['discovery_url']) . '/protocol/openid-connect/logout');

        return self::applyPublicUrl($url, $provider);
    }

    public static function startFlow(string $providerKey, string $returnUrl = ''): void {
        $provider   = self::getProviderConfig($providerKey);
        $endpoints  = self::discoverEndpoints($provider['discovery_url']);

        $codeVerifier  = self::generateCodeVerifier();
        $codeChallenge = self::generateCodeChallenge($codeVerifier);
        $state         = bin2hex(random_bytes(16));

        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        $_SESSION[self::SESSION_STATE]    = $state;
        $_SESSION[self::SESSION_VERIFIER] = $codeVerifier;
        $_SESSION[self::SESSION_PROVIDER] = $providerKey;
        // Preserve the page the user originally requested (the login page's
        // `return` param), so the callback can send them back there after
        // authentication instead of dropping them on the default home page.
        $_SESSION[self::SESSION_RETURN]   = $returnUrl;

        $callbackUrl  = self::getCallbackUrl($providerKey);
        $authEndpoint = self::applyPublicUrl($endpoints['authorization_endpoint'], $provider);

        $params = [
            'response_type'         => 'code',
            'client_id'             => $provider['client_id'],
            'redirect_uri'          => $callbackUrl,
            'scope'                 => 'openid email profile',
            'state'                 => $state,
            'code_challenge'        => $codeChallenge,
            'code_challenge_method' => 'S256',
        ];

        // OIDC max_age: the provider must ask for credentials again when the
        // user last entered them longer ago than the Mantis login lifetime.
        // Without it a live SSO session would sign the user straight back in
        // after the Mantis cookie expired. Remembered for the callback, which
        // verifies the provider honoured it.
        $maxAge = ImaticOAuth2Plugin::sessionLifetime();
        $_SESSION[self::SESSION_MAX_AGE] = $maxAge;
        if ($maxAge > 0) {
            $params['max_age'] = $maxAge;
        }

        header('Location: ' . $authEndpoint . '?' . http_build_query($params));
        exit;
    }

    public static function handleCallback(string $providerKey, string $code, string $state): int {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }

        if (!hash_equals($_SESSION[self::SESSION_STATE] ?? '', $state)) {
            trigger_error('ImaticOAuth2: state mismatch — possible CSRF', E_USER_ERROR);
        }
        if (($_SESSION[self::SESSION_PROVIDER] ?? '') !== $providerKey) {
            trigger_error('ImaticOAuth2: provider mismatch', E_USER_ERROR);
        }

        $codeVerifier = $_SESSION[self::SESSION_VERIFIER];
        $maxAge       = (int)($_SESSION[self::SESSION_MAX_AGE] ?? 0);
        unset(
            $_SESSION[self::SESSION_STATE],
            $_SESSION[self::SESSION_VERIFIER],
            $_SESSION[self::SESSION_PROVIDER],
            $_SESSION[self::SESSION_MAX_AGE]
        );

        $provider  = self::getProviderConfig($providerKey);
        $endpoints = self::discoverEndpoints($provider['discovery_url']);

        $tokens = self::exchangeCode(
            $endpoints['token_endpoint'],
            $provider['client_id'],
            $provider['client_secret'],
            $code,
            $codeVerifier,
            self::getCallbackUrl($providerKey)
        );

        if (!empty($tokens['id_token'])) {
            $userinfo = self::decodeJwtPayload($tokens['id_token']);
            self::assertFreshAuthentication($userinfo, $maxAge, time());
        } else {
            // auth_time is an ID token claim; the userinfo endpoint does not carry it.
            $userinfo = self::fetchUserinfo($endpoints['userinfo_endpoint'], $tokens['access_token']);
        }

        return self::resolveUser($providerKey, $userinfo);
    }

    /**
     * Verify the provider honoured max_age: the ID token's auth_time (when the
     * user last entered credentials) must not be older than $maxAge seconds.
     *
     * A provider that sends no auth_time is let through with a warning in the
     * PHP error log — refusing would lock everybody out of a provider that
     * simply does not implement the claim.
     *
     * @param array $claims ID token payload.
     * @param int   $maxAge The max_age sent with the authorization request; 0 = not sent.
     * @param int   $now    Current Unix time.
     * @throws RuntimeException when the authentication is too old.
     */
    public static function assertFreshAuthentication(array $claims, int $maxAge, int $now): void {
        if ($maxAge <= 0) {
            return;
        }

        if (!isset($claims['auth_time']) || !is_numeric($claims['auth_time'])) {
            error_log('ImaticOAuth2: provider sent no auth_time, max_age cannot be verified');
            return;
        }

        if ((int)$claims['auth_time'] + $maxAge + self::AUTH_TIME_LEEWAY < $now) {
            throw new RuntimeException(
                'the sign-in at the identity provider is too old and the provider did not ask for credentials again'
            );
        }
    }

    /**
     * Return (and clear) the URL the user was heading to before login was
     * required. Empty string when none was stored. The caller is responsible
     * for sanitising it (open-redirect protection) before redirecting.
     */
    public static function popReturnUrl(): string {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        $return = $_SESSION[self::SESSION_RETURN] ?? '';
        unset($_SESSION[self::SESSION_RETURN]);
        return (string) $return;
    }

    private static function exchangeCode(
        string $tokenEndpoint, string $clientId, string $clientSecret,
        string $code, string $codeVerifier, string $redirectUri
    ): array {
        $context = stream_context_create([
            'http' => [
                'method'  => 'POST',
                'header'  => "Content-Type: application/x-www-form-urlencoded\r\n"
                           . 'Authorization: Basic ' . base64_encode($clientId . ':' . $clientSecret),
                'content' => http_build_query([
                    'grant_type'    => 'authorization_code',
                    'code'          => $code,
                    'redirect_uri'  => $redirectUri,
                    'code_verifier' => $codeVerifier,
                ]),
            ],
        ]);

        $json = @file_get_contents($tokenEndpoint, false, $context);
        if ($json === false) {
            trigger_error('ImaticOAuth2: token exchange failed', E_USER_ERROR);
        }
        return json_decode($json, true);
    }

    private static function fetchUserinfo(string $userinfoEndpoint, string $accessToken): array {
        $context = stream_context_create([
            'http' => [
                'header' => 'Authorization: Bearer ' . $accessToken,
            ],
        ]);
        $json = @file_get_contents($userinfoEndpoint, false, $context);
        if ($json === false) {
            trigger_error('ImaticOAuth2: userinfo fetch failed', E_USER_ERROR);
        }
        return json_decode($json, true);
    }

    public static function resolveUser(string $providerKey, array $userinfo): int {
        $subject = $userinfo['sub'] ?? '';
        $email   = strtolower(trim($userinfo['email'] ?? ''));

        if (!$subject) {
            trigger_error('ImaticOAuth2: missing "sub" claim in token', E_USER_ERROR);
        }

        // 1. Match by stored identity (sub is stable even if email changes)
        $row = self::findIdentity($providerKey, $subject);
        if ($row) {
            self::updateLastUsed((int) $row['id']);
            return (int) $row['user_id'];
        }

        // 2. Auto-link to existing Mantis user by email (if enabled)
        if ($email && plugin_config_get('auto_link_by_email')) {
            $userId = self::findMantisUserByEmail($email);
            if ($userId) {
                self::linkIdentity($userId, $providerKey, $subject, $email);
                return $userId;
            }
        }

        // TODO: auto-register new Mantis user when allow_registration = true
        trigger_error('ImaticOAuth2: no Mantis user found for ' . $email, E_USER_ERROR);
    }

    public static function findIdentity(string $provider, string $subject): ?array {
        $result = db_query(
            'SELECT * FROM {imatic_oauth2_identities} WHERE provider = ' . db_param() . ' AND subject = ' . db_param(),
            [$provider, $subject]
        );
        $row = db_fetch_array($result);
        return $row ?: null;
    }

    public static function linkIdentity(int $userId, string $provider, string $subject, string $email): void {
        db_query(
            'INSERT INTO {imatic_oauth2_identities} (user_id, provider, subject, email, linked_at)
             VALUES (' . db_param() . ', ' . db_param() . ', ' . db_param() . ', ' . db_param() . ', ' . db_param() . ')',
            [$userId, $provider, $subject, $email, date('Y-m-d H:i:s')]
        );
    }

    public static function unlinkIdentity(int $identityId, int $userId): void {
        db_query(
            'DELETE FROM {imatic_oauth2_identities} WHERE id = ' . db_param() . ' AND user_id = ' . db_param(),
            [$identityId, $userId]
        );
    }

    /**
     * OIDC Back-Channel Logout: the provider reports that a user's session
     * there ended. Validates the logout token and ends all Mantis sessions of
     * the user it names. A token for a user Mantis does not know is accepted
     * and ignored.
     *
     * Failures are exceptions rather than trigger_error(): the caller is the
     * provider's server and must get an HTTP status, not a Mantis error page.
     *
     * @throws RuntimeException when the request or the token is not valid.
     */
    public static function handleBackchannelLogout(string $providerKey, string $logoutToken): void {
        $providers = self::getEnabledProviders();
        if ($providerKey === '' || !isset($providers[$providerKey])) {
            throw new RuntimeException('unknown or disabled provider');
        }
        if ($logoutToken === '') {
            throw new RuntimeException('missing logout_token');
        }
        $provider = $providers[$providerKey];

        require_once __DIR__ . '/ImaticOAuth2LogoutToken.php';

        // Claims first: they need no network, so a request that is not even
        // addressed to this client never makes Mantis call the provider.
        $token = ImaticOAuth2LogoutToken::decode($logoutToken);
        ImaticOAuth2LogoutToken::assertClaims(
            $token['claims'],
            self::acceptedIssuers($provider),
            (string)$provider['client_id'],
            time()
        );

        $discovery = self::fetchJson($provider['discovery_url']);
        if (empty($discovery['jwks_uri'])) {
            throw new RuntimeException('provider publishes no jwks_uri');
        }
        ImaticOAuth2LogoutToken::assertSignature(
            $token['header'],
            $token['signed'],
            $token['signature'],
            self::fetchJson($discovery['jwks_uri'])
        );

        $identity = self::findIdentity($providerKey, $token['claims']['sub']);
        if ($identity !== null) {
            self::logoutUser((int)$identity['user_id']);
        }
    }

    /**
     * URL to register at the provider as the client's back-channel logout URL.
     */
    public static function getBackchannelLogoutUrl(string $providerKey): string {
        return rtrim(config_get('path'), '/')
            . '/plugin.php?page=ImaticOAuth2/backchannel_logout&provider=' . rawurlencode($providerKey);
    }

    /**
     * Issuers a token of this provider may carry. By OIDC Discovery the issuer
     * is the discovery URL without its well-known suffix; with public_url set
     * the provider is also known under its public address.
     *
     * @return string[]
     */
    private static function acceptedIssuers(array $provider): array {
        $issuer = preg_replace('#/\.well-known/openid-configuration$#', '', $provider['discovery_url']);

        return array_values(array_unique([$issuer, self::applyPublicUrl($issuer, $provider)]));
    }

    /**
     * @throws RuntimeException
     */
    private static function fetchJson(string $url): array {
        $json = @file_get_contents($url);
        $data = $json === false ? null : json_decode($json, true);

        if (!is_array($data)) {
            throw new RuntimeException('cannot fetch ' . $url);
        }
        return $data;
    }

    /**
     * End every Mantis session of a user, on all browsers.
     *
     * The login cookie is the user's cookie_string, so giving the user a new
     * one invalidates every cookie handed out so far — the same thing the core
     * does when a password changes. API tokens are not affected; the user's
     * RSS feed links are (their key is derived from cookie_string).
     */
    public static function logoutUser(int $userId): void {
        db_query(
            'UPDATE {user} SET cookie_string = ' . db_param() . ' WHERE id = ' . db_param(),
            [auth_generate_unique_cookie_string(), $userId]
        );
        user_clear_cache($userId);

        // Reauthentication token: without the session it belongs to it is dead weight.
        token_delete(TOKEN_AUTHENTICATED, $userId);
    }

    /**
     * End every Mantis session of every user.
     *
     * @return int Number of users whose sessions were ended.
     */
    public static function logoutAllUsers(): int {
        $userIds = array_column(self::fetchRows(db_query('SELECT id FROM {user}')), 'id');

        foreach ($userIds as $userId) {
            self::logoutUser((int)$userId);
        }
        return count($userIds);
    }

    public static function getAllIdentities(): array {
        return self::fetchRows(db_query(
            'SELECT * FROM {imatic_oauth2_identities} ORDER BY linked_at DESC'
        ));
    }

    public static function getUserIdentities(int $userId): array {
        return self::fetchRows(db_query(
            'SELECT * FROM {imatic_oauth2_identities} WHERE user_id = ' . db_param() . ' ORDER BY linked_at DESC',
            [$userId]
        ));
    }

    private static function fetchRows($result): array {
        $rows = [];
        while ($row = db_fetch_array($result)) {
            $rows[] = $row;
        }
        return $rows;
    }

    private static function findMantisUserByEmail(string $email): ?int {
        $result = db_query(
            'SELECT id FROM {user} WHERE LOWER(email) = ' . db_param() . ' AND enabled = ' . db_param(),
            [$email, true]
        );
        $row = db_fetch_array($result);
        return $row ? (int) $row['id'] : null;
    }

    private static function updateLastUsed(int $identityId): void {
        db_query(
            'UPDATE {imatic_oauth2_identities} SET last_used = ' . db_param() . ' WHERE id = ' . db_param(),
            [date('Y-m-d H:i:s'), $identityId]
        );
    }

    private static function applyPublicUrl(string $url, array $providerConfig): string {
        if (empty($providerConfig['public_url'])) {
            return $url;
        }
        $parsed       = parse_url($providerConfig['discovery_url']);
        $internalBase = $parsed['scheme'] . '://' . $parsed['host'] . (isset($parsed['port']) ? ':' . $parsed['port'] : '');
        return str_replace($internalBase, rtrim($providerConfig['public_url'], '/'), $url);
    }

    private static function generateCodeVerifier(): string {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    private static function generateCodeChallenge(string $verifier): string {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    private static function getCallbackUrl(string $providerKey): string {
        $base = rtrim(config_get('path'), '/');
        $page = html_entity_decode(plugin_page('callback', false, 'ImaticOAuth2'), ENT_QUOTES, 'UTF-8');
        if (!preg_match('#^https?://#', $page)) {
            $page = $base . '/' . ltrim($page, '/');
        }
        return $page;
    }

    private static function decodeJwtPayload(string $jwt): array {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            trigger_error('ImaticOAuth2: invalid id_token format', E_USER_ERROR);
        }
        $payload = json_decode(base64_decode(strtr($parts[1], '-_', '+/')), true);
        if (empty($payload)) {
            trigger_error('ImaticOAuth2: cannot decode id_token payload', E_USER_ERROR);
        }
        return $payload;
    }
}
