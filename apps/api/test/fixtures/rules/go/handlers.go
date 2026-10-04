// Fixtures for the Go rules with net/http: SQL, commands, paths, outbound requests and HTML output.
package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

type Server struct {
	db *sql.DB
}

type Filter struct {
	Name string
}

func (s *Server) Search(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: aise.go.sqli.tainted-sql-string
	rows, err := s.db.Query("SELECT * FROM users WHERE name = '" + name + "'")
	if err != nil {
		return
	}
	defer rows.Close()

	query := fmt.Sprintf("SELECT * FROM orders WHERE status = '%s'", r.FormValue("status"))
	// ruleid: aise.go.sqli.tainted-sql-string
	s.db.Exec(query)

	// ok: aise.go.sqli.tainted-sql-string
	s.db.Query("SELECT * FROM users WHERE name = $1", name)

	id, err := strconv.Atoi(r.FormValue("id"))
	// ok: aise.go.sqli.tainted-sql-string
	s.db.QueryRow("SELECT * FROM users WHERE id = " + strconv.Itoa(id))
}

func (s *Server) Filtered(w http.ResponseWriter, r *http.Request) {
	var f Filter
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		return
	}
	// ruleid: aise.go.sqli.tainted-sql-string
	s.db.QueryContext(r.Context(), "SELECT * FROM users WHERE name = '"+f.Name+"'")
}

func Tools(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// ruleid: aise.go.cmdi.tainted-command
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()

	tool := r.URL.Query().Get("tool")
	// ruleid: aise.go.cmdi.tainted-command
	exec.Command(tool, "--version").Run()

	// ok: aise.go.cmdi.tainted-command
	exec.Command("ping", "-c", "1", "example.com").Run()
}

func Files(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	// ruleid: aise.go.path.tainted-path
	data, _ := os.ReadFile("/srv/files/" + name)
	w.Header().Set("Content-Type", "application/octet-stream")

	// ruleid: aise.go.path.tainted-path
	http.ServeFile(w, r, filepath.Join("/srv/files", name))

	// ok: aise.go.path.tainted-path
	http.ServeFile(w, r, filepath.Join("/srv/files", filepath.Base(name)))
	_ = data
}

func Proxy(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: aise.go.ssrf.tainted-url
	resp, err := http.Get(target)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	user := r.URL.Query().Get("user")
	// ok: aise.go.ssrf.tainted-url
	http.Get(fmt.Sprintf("https://api.example.com/users/%s", user))
}

func Greet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: aise.go.xss.tainted-response
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)

	// ok: aise.go.xss.tainted-response
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))

	// ruleid: aise.go.xss.tainted-response
	page := template.HTML("<p>" + name + "</p>")
	_ = page

	// ok: aise.go.xss.tainted-response
	fmt.Fprintf(os.Stderr, "greeted %s\n", name)
}
