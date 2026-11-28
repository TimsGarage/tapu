package tapugin

import "errors"

var (
	errMissingIssuer       = errors.New("tapugin: IssuerURL is required")
	errMissingToken        = errors.New("tapugin: Bearer token is required")
	errMissingKeyID        = errors.New("tapugin: token is missing a key ID (kid)")
	errInvalidToken        = errors.New("tapugin: access token is invalid or expired")
	errNotAccessToken      = errors.New("tapugin: token is not an access token")
	errAudienceMismatch    = errors.New("tapugin: token audience does not match the expected service")
	errDevModeInProduction = errors.New("tapugin: DevMode is not allowed when APP_ENV=production")
)
