package tapugin

import "errors"

var (
	errMissingIssuer       = errors.New("tapugin: IssuerURL is required")
	errMissingToken        = errors.New("tapugin: Bearer token is required")
	errDevModeInProduction = errors.New("tapugin: DevMode is not allowed when APP_ENV=production")
)
