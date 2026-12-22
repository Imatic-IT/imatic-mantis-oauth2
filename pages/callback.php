<?php
/**
 * OAuth2 callback handler.
 *
 * Start flow:  plugin.php?page=ImaticOAuth2/callback&provider=keycloak&action=start
 * Provider callback: plugin.php?page=ImaticOAuth2/callback&code=...&state=...
 *   (provider is not in the callback URL — it is read from the session set by startFlow)
 *
 * Mantis core is already loaded via plugin.php.
 *
 * Keycloak Valid redirect URI: http://localhost:8001/plugin.php?page=ImaticOAuth2/callback
 */

require_once dirname(__DIR__) . '/ImaticOAuth2Core.php';
require_once dirname(__DIR__) . '/config/config.php';

/**
 * Render a login failure as a regular Mantis page and stop.
 *
 * Answers with HTTP 200 like Mantis' own error pages do: the user gets a
 * readable message and a link back to the login page instead of a bare 4xx/5xx.
 * The reason is written to the PHP error log so a failed login can be traced.
 *
 * @param string $message Plain-text reason, escaped here before output.
 * @return void
 */
function imatic_oauth2_error_page(string $message): void
{
    error_log('ImaticOAuth2: ' . $message);

    layout_login_page_begin();
    html_operation_failure(
        auth_login_page(),
        htmlspecialchars($message, ENT_QUOTES, 'UTF-8')
    );
    layout_login_page_end();
    exit;
}

$action = gpc_get_string('action', '');

if ($action === IMATIC_OAUTH2_ACTION_START) {
    $provider = gpc_get_string('provider', '');
    if (!$provider) {
        imatic_oauth2_error_page('Missing OAuth2 provider');
        exit;
    }
} else {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    $provider = $_SESSION['oauth2_provider'] ?? '';
    if (!$provider) {
        imatic_oauth2_error_page('Missing OAuth2 provider — session expired or invalid request');
        exit;
    }
}

if ($action === IMATIC_OAUTH2_ACTION_START) {
    // Carry the originally requested page (login page's `return`) through the
    // provider round-trip so the callback can send the user back to it.
    ImaticOAuth2Core::startFlow($provider, gpc_get_string('return', ''));
    exit;
}

$code  = gpc_get_string('code', '');
$state = gpc_get_string('state', '');
$error = gpc_get_string('error', '');

if ($error) {
    $errorDesc = gpc_get_string('error_description', $error);
    imatic_oauth2_error_page('OAuth2 error: ' . $errorDesc);
    exit;
}

if (!$code || !$state) {
    imatic_oauth2_error_page('Invalid OAuth2 callback — missing code or state');
    exit;
}

try {
    $userId = ImaticOAuth2Core::handleCallback($provider, $code, $state);

    if (!auth_login_user($userId)) {
        imatic_oauth2_error_page('Login failed — account is disabled or does not exist.');
        exit;
    }

    // Same expiry as the Mantis login cookie, so the logout intercept keeps
    // working for as long as the login itself does.
    $lifetime = ImaticOAuth2Plugin::sessionLifetime();

    setcookie(IMATIC_OAUTH2_COOKIE_NAME, $provider, [
        'expires'  => $lifetime === 0 ? 0 : time() + $lifetime,
        'path'     => '/',
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    // Send the user back to the page they originally requested. Open-redirect
    // protection: string_sanitize_url() forces a local Mantis URL, so a forged
    // `return` cannot bounce them off-site. Fall back to the default home page
    // when no return was preserved.
    $returnUrl = ImaticOAuth2Core::popReturnUrl();
    $target    = $returnUrl !== '' ? $returnUrl : config_get('default_home_page');

    // Sanitising is delegated to print_header_redirect()'s $p_sanitize flag,
    // which internally calls string_sanitize_url($url, true) -> an absolute,
    // same-origin URL (open-redirect protection preserved). We must NOT
    // pre-sanitise here: passing an already-absolute URL with the default
    // $p_absolute=false makes print_header_redirect() prepend config path again,
    // producing https://host/https://host/... .
    print_header_redirect($target, true, true);

} catch (Throwable $e) {
    imatic_oauth2_error_page('OAuth2 login failed: ' . $e->getMessage());
}
