<?php
/**
 * OIDC Back-Channel Logout endpoint.
 *
 *   POST plugin.php?page=ImaticOAuth2/backchannel_logout&provider=<key>
 *   Content-Type: application/x-www-form-urlencoded
 *   logout_token=<signed JWT>
 *
 * Called by the identity provider, server to server, when the user's session
 * there ends (logout in another application, session revoked by an admin, …).
 * There is no browser and no Mantis login behind the request: the signature of
 * the logout token is what authorises it. All Mantis sessions of the user the
 * token names are ended.
 *
 * Answers as the specification asks: 200 when the logout was carried out (or
 * there was nothing to do), 400 for a token that does not validate.
 */

require_once dirname( __DIR__ ) . '/ImaticOAuth2Core.php';

/**
 * @param int    $p_status HTTP status.
 * @param string $p_error  Reason; logged and returned to the provider. Empty on success.
 * @return void
 */
function imatic_oauth2_backchannel_respond( int $p_status, string $p_error = '' ): void {
    http_response_code( $p_status );
    header( 'Cache-Control: no-store' );

    if( $p_error !== '' ) {
        error_log( 'ImaticOAuth2: back-channel logout refused: ' . $p_error );
        header( 'Content-Type: application/json' );
        echo json_encode( [ 'error' => 'invalid_request', 'error_description' => $p_error ] );
    }
    exit;
}

if( ( $_SERVER['REQUEST_METHOD'] ?? '' ) !== 'POST' ) {
    header( 'Allow: POST' );
    imatic_oauth2_backchannel_respond( 405, 'POST required' );
}

try {
    ImaticOAuth2Core::handleBackchannelLogout(
        gpc_get_string( 'provider', '' ),
        gpc_get_string( 'logout_token', '' )
    );
} catch( Throwable $e ) {
    imatic_oauth2_backchannel_respond( 400, $e->getMessage() );
}

imatic_oauth2_backchannel_respond( 200 );
