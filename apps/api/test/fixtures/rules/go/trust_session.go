package sample

import "net/http"

func bad(sess interface{ Values map[interface{}]interface{} }, r *http.Request) {
	// ruleid: aise.go.trust.tainted-session
	sess.Values["role"] = r.FormValue("role")
}

func ok(sess interface{ Values map[interface{}]interface{} }) {
	// ok: aise.go.trust.tainted-session
	sess.Values["role"] = "user"
}
