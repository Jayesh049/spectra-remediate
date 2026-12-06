// Fixtures for shared web-config rules in Go (coverage wave 3).
package webconfig

import (
	"net/http"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/csrf"
)

func Fetch() (*http.Response, error) {
	// ruleid: aise.generic.transport.cleartext-url
	return http.Get("http://api.example.com/data")
}

func Decode(token string) (*jwt.Token, error) {
	// ruleid: aise.generic.auth.jwt-validation-disabled
	return jwt.Parse(token, jwt.WithoutClaimsValidation())
}

func Cors(app *gin.Engine) {
	cfg := cors.Config{
		// ruleid: aise.generic.config.cors-any-origin-credentials
		AllowAllOrigins:  true,
		AllowCredentials: true,
	}
	app.Use(cors.New(cfg))
}

func SessionCookie(w http.ResponseWriter) {
	// ruleid: aise.generic.config.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session_token", Value: "abc", HttpOnly: false})
}

func DebugMode() {
	// ruleid: aise.generic.config.error-details-exposed
	gin.SetMode(gin.DebugMode)
}

func SkipCsrf(r *http.Request) *http.Request {
	// ruleid: aise.generic.config.csrf-disabled
	return csrf.UnsafeSkipCheck(r)
}