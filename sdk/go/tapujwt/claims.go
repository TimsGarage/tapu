package tapujwt

import "github.com/golang-jwt/jwt/v5"

// Claims represents the verified claims from a Tapu-issued access token.
type Claims struct {
	jwt.RegisteredClaims

	TokenType string `json:"token_type"`
	ClientID  string `json:"client_id"`
	Username  string `json:"username,omitempty"`
	Scope     string `json:"scope"`
}

// HasScope reports whether the token's scope string contains the given scope.
func (c *Claims) HasScope(scope string) bool {
	for _, s := range splitScope(c.Scope) {
		if s == scope {
			return true
		}
	}
	return false
}

func splitScope(scope string) []string {
	var result []string
	start := 0
	for i := 0; i <= len(scope); i++ {
		if i == len(scope) || scope[i] == ' ' {
			if i > start {
				result = append(result, scope[start:i])
			}
			start = i + 1
		}
	}
	return result
}
