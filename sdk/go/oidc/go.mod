module github.com/timsgarage/tapu/sdk/go/oidc

go 1.27.4

require (
	github.com/golang-jwt/jwt/v5 v5.3.1
	github.com/timsgarage/tapu/sdk/go/tapujwt v0.0.0
)

replace github.com/timsgarage/tapu/sdk/go/tapujwt => ../tapujwt
