<?php
define( 'IMATIC_OAUTH2_LOGIN_PAGE',       'login_page.php' );
define( 'IMATIC_OAUTH2_CREDENTIAL_PAGE',  'login_password_page.php' );
define( 'IMATIC_OAUTH2_COOKIE_NAME',  'imatic_oauth2_session' );
define( 'IMATIC_OAUTH2_DEFAULT_SESSION_LIFETIME', 7 * 24 * 60 * 60 );
define( 'IMATIC_OAUTH2_ACTION_START', 'start' );
define( 'IMATIC_OAUTH2_ACTION_LINK',   'link' );
define( 'IMATIC_OAUTH2_ACTION_UNLINK', 'unlink' );
define( 'IMATIC_OAUTH2_ACTION_LOGOUT_USER', 'logout_user' );
define( 'IMATIC_OAUTH2_ACTION_LOGOUT_ALL',  'logout_all' );

class ImaticOAuth2Plugin extends MantisPlugin {

    public function register(): void {
        $this->name        = 'ImaticOAuth2';
        $this->description = 'OAuth2 / OIDC login for Mantis (Keycloak, Microsoft, Google)';
        $this->version     = '1.5.1';
        // Makes the plugin name on manage_plugin_page.php a link to pages/admin.php.
        $this->page        = 'admin';
        $this->requires    = ['MantisCore' => '2.0.0'];
        $this->author      = 'Imatic It s.r.o.';
        $this->contact     = 'info@imatic.cz';
        $this->url         = 'https://www.imatic.cz/';
    }

    public function schema(): array {
        return [
            0 => ['CreateTableSQL', [db_get_table('imatic_oauth2_identities'), "
                id          I NOTNULL AUTOINCREMENT PRIMARY,
                user_id     I NOTNULL,
                provider    C(50) NOTNULL,
                subject     C(255) NOTNULL,
                email       C(255),
                linked_at   T NOTNULL,
                last_used   T
            "]],
        ];
    }

    public function config(): array {
        return [
            'auto_link_by_email' => true,
            'allow_registration' => false,
        ];
    }

    public function hooks(): array {
        return [
            'EVENT_LAYOUT_RESOURCES' => 'injectScript',
            'EVENT_MENU_MANAGE'      => 'addManageMenu',
            'EVENT_AUTH_USER_FLAGS'  => 'authUserFlags',
        ];
    }

    /**
     * Login flags for the core:
     *
     * - Session lifetime: the login cookie expires
     *   $g_imatic_oauth2_session_lifetime seconds after login (default 7 days)
     *   instead of living as long as the browser keeps its session — which,
     *   with session restore, is indefinitely. Applies to every login without
     *   "remember me", OAuth2 or password.
     * - $g_imatic_oauth2_disable_password_login = ON turns off username +
     *   password login. The core then rejects every password in
     *   auth_does_password_match(), which covers the login form,
     *   reauthentication, the SOAP API and password changes. Ignored while no
     *   provider is enabled, so a broken provider configuration cannot lock
     *   everybody out.
     */
    public function authUserFlags(string $p_event, array $p_args): ?AuthFlags {
        $lifetime        = self::sessionLifetime();
        $disablePassword = $this->isPasswordLoginDisabled();

        if ($lifetime === 0 && !$disablePassword) {
            return null;
        }

        $flags = new AuthFlags();
        $flags->setSessionLifetime($lifetime);
        if ($disablePassword) {
            $flags->setCanUseStandardLogin(false);
        }
        return $flags;
    }

    /**
     * Seconds a login stays valid in the browser; 0 = until the browser session
     * ends. Anything but a non-negative integer falls back to the default.
     */
    public static function sessionLifetime(): int {
        $lifetime = config_get_global('imatic_oauth2_session_lifetime', IMATIC_OAUTH2_DEFAULT_SESSION_LIFETIME);

        if (!is_numeric($lifetime) || $lifetime < 0) {
            return IMATIC_OAUTH2_DEFAULT_SESSION_LIFETIME;
        }
        return (int)$lifetime;
    }

    private function isPasswordLoginDisabled(): bool {
        if (config_get_global('imatic_oauth2_disable_password_login', OFF) != ON) {
            return false;
        }

        require_once __DIR__ . '/ImaticOAuth2Core.php';
        return !empty(ImaticOAuth2Core::getEnabledProviders());
    }

    public function injectScript(string $p_event): void {
        if ($this->isLoginPage()) {
            $this->injectLoginButtons();
        } else {
            $this->injectLogoutIntercept();
        }
    }

    public function addManageMenu(): array {
        if (!access_has_global_level(config_get('manage_plugin_threshold'))) {
            return [];
        }
        return ['<a href="' . plugin_page('admin') . '">OAuth2 Identity</a>'];
    }

    private function injectLogoutIntercept(): void {
        if (empty($_COOKIE[IMATIC_OAUTH2_COOKIE_NAME])) {
            return;
        }
        echo '<script data-oauth2-logout-url="' . plugin_page('logout', false, 'ImaticOAuth2') . '" src="' . plugin_file('index.js') . '"></script>';
    }

    private function injectLoginButtons(): void {
        require_once __DIR__ . '/ImaticOAuth2Core.php';
        require_once __DIR__ . '/config/config.php';

        $providers = ImaticOAuth2Core::getEnabledProviders();
        if (empty($providers)) {
            return;
        }

        // The login page carries the originally requested page in `return`
        // (Mantis redirects unauthenticated users to login_page.php?return=…).
        // Forward it through the OAuth start URL so it survives the provider
        // round-trip and the callback can send the user back there.
        $return = gpc_get_string('return', '');

        $buttons = [];
        foreach ($providers as $key => $provider) {
            $url = html_entity_decode(
                plugin_page('callback', false, 'ImaticOAuth2'),
                ENT_QUOTES,
                'UTF-8'
            ) . '&provider=' . urlencode($key) . '&action=' . IMATIC_OAUTH2_ACTION_START;

            if ($return !== '') {
                $url .= '&return=' . urlencode($return);
            }

            $buttons[] = [
                'url'   => $url,
                'label' => $provider['label'],
            ];
        }

        $buttonsJson = htmlspecialchars(
            json_encode($buttons, JSON_UNESCAPED_UNICODE),
            ENT_QUOTES,
            'UTF-8'
        );
        $orText = htmlspecialchars(plugin_lang_get('or_divider'), ENT_QUOTES, 'UTF-8');

        // With password login disabled the form is useless: let the script hide
        // it and leave only the provider buttons.
        $hideForm = $this->isPasswordLoginDisabled() ? ' data-oauth2-hide-form="1"' : '';

        echo '<script data-oauth2-buttons="' . $buttonsJson . '" data-oauth2-or-text="' . $orText . '"' . $hideForm . ' src="' . plugin_file('index.js') . '"></script>';
    }

    private function isLoginPage(): bool {
        // login_page.php       — normal login entry point
        // login_password_page.php — password / credential step, also where core
        //   reauthentication (admin & config pages) sends an already-logged-in
        //   user. Injecting the provider buttons here lets reauth use OAuth2
        //   instead of forcing a password; auth_login_user() in the callback
        //   sets TOKEN_AUTHENTICATED, which satisfies the reauth check.
        $page = basename($_SERVER['SCRIPT_NAME'] ?? '');
        return $page === IMATIC_OAUTH2_LOGIN_PAGE
            || $page === IMATIC_OAUTH2_CREDENTIAL_PAGE;
    }
}
