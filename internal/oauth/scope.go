package oauth

import (
	"sort"
	"strings"
)

const (
	ScopeOpenID  = "openid"
	ScopeProfile = "profile"
)

func NormalizeScope(value string) (string, bool) {
	// Some proxies/browsers re-encode the form-style space ("+") in the
	// query as %2B, which decodes to a literal '+'. Treat it as a
	// separator so "openid+profile" is accepted.
	requested := strings.Fields(strings.ReplaceAll(value, "+", " "))
	accepted := make(map[string]struct{})

	for _, scope := range requested {
		switch scope {
		case ScopeOpenID, ScopeProfile:
			accepted[scope] = struct{}{}
		default:
			return "", false
		}
	}

	if _, exists := accepted[ScopeOpenID]; !exists {
		return "", false
	}

	result := make([]string, 0, len(accepted))
	for scope := range accepted {
		result = append(result, scope)
	}

	sort.Strings(result)

	return strings.Join(result, " "), true
}

func ScopeContains(scope string, expected string) bool {
	for _, value := range strings.Fields(scope) {
		if value == expected {
			return true
		}
	}

	return false
}
