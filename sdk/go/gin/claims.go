package tapugin

import "github.com/timsgarage/tapu/sdk/go/tapujwt"

// Claims represents the verified claims from a Tapu-issued access token.
// It is an alias for tapujwt.Claims so existing code keeps working.
type Claims = tapujwt.Claims
