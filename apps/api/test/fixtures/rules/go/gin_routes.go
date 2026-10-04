// Fixtures for the Go rules with Gin and GORM.
package routes

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type User struct {
	Name string
}

type LoginRequest struct {
	Email string `json:"email"`
}

func Register(r *gin.Engine, db *gorm.DB) {
	r.GET("/users", func(c *gin.Context) {
		name := c.Query("name")
		var users []User
		// ruleid: aise.go.sqli.tainted-sql-string
		db.Where("name = '" + name + "'").Find(&users)

		// ok: aise.go.sqli.tainted-sql-string
		db.Where("name = ?", name).Find(&users)
		c.JSON(http.StatusOK, users)
	})

	r.POST("/login", func(c *gin.Context) {
		var req LoginRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "bad request"})
			return
		}
		var user User
		// ruleid: aise.go.sqli.tainted-sql-string
		db.Raw("SELECT * FROM users WHERE email = '" + req.Email + "'").Scan(&user)
		c.JSON(http.StatusOK, user)
	})

	r.GET("/download", func(c *gin.Context) {
		// ruleid: aise.go.path.tainted-path
		c.File("/srv/files/" + c.Param("name"))
	})
}
