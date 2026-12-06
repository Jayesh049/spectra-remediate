package sample

import "net/http"

func bad(w http.ResponseWriter, r *http.Request) {
	// ruleid: aise.go.redirect.tainted-url
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
}

func ok(w http.ResponseWriter, r *http.Request) {
	// ok: aise.go.redirect.tainted-url
	http.Redirect(w, r, "/home", http.StatusFound)
}
