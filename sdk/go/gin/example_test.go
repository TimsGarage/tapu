package tapugin_test

import (
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	tapugin "github.com/timsgarage/tapu/sdk/go/gin"
)

// Example demonstrates how to protect a Gin API with Tapu authentication.
func Example() {
	mw, err := tapugin.NewMiddleware(tapugin.Config{
		IssuerURL: "https://auth.example.com", // your Tapu server
		Audience:  "my-api",                   // your service audience
	})
	if err != nil {
		log.Fatal(err)
	}

	r := gin.Default()

	// Protected routes — require a valid Tapu access token
	api := r.Group("/api")
	api.Use(mw.AuthRequired())
	{
		api.GET("/me", func(c *gin.Context) {
			subject, _ := tapugin.SubjectFromContext(c)
			username, _ := tapugin.UsernameFromContext(c)
			c.JSON(http.StatusOK, gin.H{
				"subject":  subject,
				"username": username,
			})
		})

		// Require a specific OAuth scope
		api.POST("/admin",
			mw.RequireScope("admin"),
			func(c *gin.Context) {
				c.JSON(http.StatusOK, gin.H{"ok": true})
			},
		)
	}

	// Public route with optional auth
	r.GET("/health", mw.AuthOptional(), func(c *gin.Context) {
		_, authenticated := tapugin.ClaimsFromContext(c)
		c.JSON(http.StatusOK, gin.H{"authenticated": authenticated})
	})

	_ = r.Run(":3000")
}
