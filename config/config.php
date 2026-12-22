<?php
/**
 * ImaticOAuth2 — provider configuration reference.
 *
 * Add the following block to mantis/config/config_inc.php (never commit secrets):
 *
 * $g_imatic_oauth2_providers = [
 *     'keycloak' => [
 *         'discovery_url' => 'https://keycloak.example.com/realms/myrealm/.well-known/openid-configuration',
 *         'client_id'     => 'mantis',
 *         'client_secret' => 'REPLACE_WITH_SECRET',   // never commit to VCS
 *         'label'         => 'Sign in with Keycloak',
 *         'enabled'       => true,
 *         // 'public_url' => 'http://localhost:8080',  // set when discovery_url uses an internal Docker hostname
 *     ],
 *     // 'microsoft' => [
 *     //     'discovery_url' => 'https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration',
 *     //     'client_id'     => 'YOUR_APP_ID',
 *     //     'client_secret' => 'REPLACE_WITH_SECRET',
 *     //     'label'         => 'Sign in with Microsoft',
 *     //     'enabled'       => true,
 *     // ],
 * ];
 *
 * Optional: allow login only through the providers above. Passwords stop
 * working everywhere (login form, reauthentication, SOAP API); API tokens keep
 * working. Set back to OFF to get password login back, e.g. during a provider outage.
 *
 * $g_imatic_oauth2_disable_password_login = ON;
 *
 * Optional: how long a login stays valid in the browser, in seconds. Default is
 * 7 days; 0 keeps it until the browser session ends. Also sent to the provider
 * as max_age, so it asks for credentials again after the same time.
 *
 * $g_imatic_oauth2_session_lifetime = 7 * 24 * 60 * 60;
 */
