# ImaticOAuth2

Mantis plugin that adds OAuth2 / OIDC login alongside the standard username+password form. Tested with Keycloak.

## Requirements

- MantisBT 2.x
- PHP 7.4+
- `allow_url_fopen = On` in `php.ini` (used to fetch the OIDC discovery document and exchange tokens)

## Installation

1. Copy the `ImaticOAuth2/` directory to `mantis/plugins/`.
2. Go to **Manage → Plugins** in Mantis and install *ImaticOAuth2*.
3. Add provider configuration to `mantis/config/config_inc.php` (see below).

## Configuration

Add to `config/config_inc.php` — never commit secrets to version control:

```php
$g_imatic_oauth2_providers = [
    'keycloak' => [
        'discovery_url' => 'https://keycloak.example.com/realms/myrealm/.well-known/openid-configuration',
        'client_id'     => 'mantis',
        'client_secret' => 'REPLACE_WITH_SECRET',
        'label'         => 'Sign in with Keycloak',
        'enabled'       => true,
        // 'public_url' => 'http://localhost:8080',  // only needed when discovery_url uses an internal Docker hostname
    ],
];
```

Multiple providers are supported — add more keys to the array.

### `public_url`

When running Mantis and Keycloak in Docker, PHP reaches Keycloak via an internal hostname (e.g. `keycloak:8080`) but the browser cannot. Set `public_url` to the browser-accessible base URL of the provider:

```php
'discovery_url' => 'http://keycloak:8080/realms/myrealm/.well-known/openid-configuration',
'public_url'    => 'http://localhost:8080',
```

The plugin substitutes the internal hostname with `public_url` only for browser redirects (authorization and end_session). Token exchange stays on the internal network.

### Disabling password login

To allow login only through the configured providers, add to `config/config_inc.php`:

```php
$g_imatic_oauth2_disable_password_login = ON;
```

Mantis then rejects every password: login form, reauthentication, SOAP API and
password changes. The login pages hide the password form and show only the
provider buttons.
API tokens and existing sessions keep working. The switch is ignored while no
provider is enabled. Setting it back to `OFF` restores password login (the way
back in during a provider outage).

Also turn off the core paths that log a user in through an e-mail link:

```php
$g_lost_password_feature = OFF;
$g_send_reset_password   = OFF;
$g_allow_signup          = OFF;
```

### Session lifetime

A login expires 7 days after it was made. To change that, add to
`config/config_inc.php` (seconds; `0` = until the browser session ends):

```php
$g_imatic_oauth2_session_lifetime = 7 * 24 * 60 * 60;
```

It applies to every login without "remember me", OAuth2 or password; the
lifetime is not extended by activity. "Remember me" on the password form keeps
using the core `$g_cookie_time_length` (365 days by default).

The same value is sent to the provider as the OIDC `max_age` parameter: a user
who last entered credentials at the provider longer ago than that is asked for
them again, even while the provider's SSO session is still alive. The callback
checks the `auth_time` claim of the ID token and refuses the login when the
provider ignored `max_age`; a provider that sends no `auth_time` at all is let
through with a warning in the PHP error log. With `0` no `max_age` is sent.

The cookie expiry itself is enforced by the browser, not by the server.

### Signing users out

**Manage → OAuth2 Identity** can end sessions on the server side:

- **Sign out all users** — ends every Mantis session of every user, the
  administrator's included. Use it once after deploying the session lifetime,
  so that cookies issued earlier (which never expire) stop working.
- **Sign out** in an identity row — ends all sessions of that one user.

Both give the user a new `cookie_string`, like a password change does. API
tokens keep working; the user's RSS feed links change.

### Keycloak client setup

In Keycloak admin:
- **Valid redirect URIs:** `https://your-mantis.example.com/plugin.php?page=ImaticOAuth2/callback`
- **Valid post-logout redirect URIs:** `https://your-mantis.example.com/*`
- **Standard flow** enabled, **PKCE** supported

## How it works

### Login flow

```
1. User clicks "Sign in with Keycloak" on the login page
2. Plugin generates PKCE code_verifier + state, stores them in PHP session
3. Browser is redirected to Keycloak's authorization_endpoint
4. Keycloak authenticates the user and redirects back with ?code=...&state=...
5. Plugin verifies state, exchanges code for tokens (PKCE)
6. id_token payload is decoded to get email + sub (no extra userinfo request)
7. Mantis user is resolved by sub, then by email (auto-link), then error
8. auth_login_user() creates a standard Mantis session
9. Browser is redirected to the Mantis home page
```

### Logout flow

```
1. User clicks logout
2. JS intercept rewrites the logout link to the plugin logout page
   (only active when the OAuth session cookie is present)
3. Plugin reads the provider from the session cookie, calls auth_logout()
4. Browser is redirected to the provider's end_session_endpoint
5. Provider clears its SSO session and redirects back to the Mantis login page
```

Standard Mantis username/password sessions are not affected — the JS intercept
only fires when the `imatic_oauth2_session` cookie is set.

### Back-channel logout

The plugin implements [OIDC Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html):
when a user's session at the provider ends (logout in another application,
session revoked by an administrator), the provider POSTs a signed
`logout_token` to Mantis and Mantis ends that user's sessions.

```
POST plugin.php?page=ImaticOAuth2/backchannel_logout&provider=<provider key>
```

The exact URL for each provider is shown on **Manage → OAuth2 Identity**.
Register it at the provider — in Keycloak: *Clients → mantis → Settings →
Logout settings → Backchannel logout URL*. No Mantis configuration is needed.

- The provider's server must reach the URL over the network.
- The token's signature (RS256/RS384/RS512) is verified against the provider's
  `jwks_uri`, together with `iss`, `aud`, `iat`, the logout event and `sub`.
  Tokens that carry only `sid` are refused — Mantis keeps no provider session id.
- Mantis has one login cookie per user, not per session: a logout at the
  provider ends the user's Mantis sessions on **all** browsers. That includes a
  logout started in Mantis itself, which the provider reports back.
- A refused request is answered with HTTP 400 and its reason is written to the
  PHP error log.

### User resolution

The plugin never creates Mantis users automatically (configurable). On first OAuth login it matches the incoming identity to an existing Mantis account:

1. **By stored identity** — `imatic_oauth2_identities.subject` (stable across email changes)
2. **By email** — if `auto_link_by_email = true` (default) and the email from the token matches a Mantis user email

Once linked, the identity record is reused on subsequent logins. Admins can unlink identities via **Manage → OAuth2 Identities**.

## Database

```sql
CREATE TABLE {imatic_oauth2_identities} (
    id        INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id   INT UNSIGNED NOT NULL,
    provider  VARCHAR(50) NOT NULL,
    subject   VARCHAR(255) NOT NULL,   -- OAuth2 "sub" claim
    email     VARCHAR(255),
    linked_at DATETIME NOT NULL,
    last_used DATETIME,
    UNIQUE KEY uq_provider_subject (provider, subject),
    INDEX idx_user_id (user_id)
);
```

The table is created automatically on plugin install via the Mantis schema system.

## Security

- **PKCE** (S256) is required on every flow — protects against authorization code interception.
- **State** parameter is verified on every callback — CSRF protection.
- `client_secret` is read from `config_inc.php` and never stored in the plugin files.
- `sub` (not email) is used as the stable identity key — email changes in the provider do not break the link.
- Logging in via OAuth never creates a new Mantis user unless explicitly implemented.
- `max_age` is sent with every authorization request and `auth_time` is verified on the callback — a login is never older than the configured session lifetime.
- Back-channel logout tokens are accepted only with a valid signature from the provider's published keys.
- Logout redirects to the provider's `end_session_endpoint` so the SSO session is also cleared.

## File structure

```
ImaticOAuth2/
├── ImaticOAuth2.php        — plugin registration, hooks, JS injection
├── ImaticOAuth2Core.php    — OIDC discovery, token exchange, user resolution, sign-out
├── ImaticOAuth2LogoutToken.php — validation of back-channel logout tokens
├── pages/
│   ├── callback.php        — handles ?action=start and the provider callback
│   ├── logout.php          — Mantis logout + provider end_session redirect
│   ├── backchannel_logout.php — endpoint the provider calls when its session ends
│   └── admin.php           — admin UI: identities, sign-out, back-channel logout URL
├── config/
│   └── config.php          — configuration reference (no runtime logic)
├── js/
│   └── index.js            — webpack source
├── files/
│   └── index.js            — built bundle served by plugin_file()
└── webpack.config.js
```

## Other providers

Any provider that exposes an OIDC discovery document works. Only Keycloak has been tested.

### Microsoft Entra ID (Azure AD) — untested

```php
'microsoft' => [
    'discovery_url' => 'https://login.microsoftonline.com/{tenant-id}/v2.0/.well-known/openid-configuration',
    'client_id'     => 'YOUR_APP_ID',
    'client_secret' => 'REPLACE_WITH_SECRET',
    'label'         => 'Sign in with Microsoft',
    'enabled'       => true,
],
```

Register a redirect URI in Azure: `https://your-mantis.example.com/plugin.php?page=ImaticOAuth2/callback`

