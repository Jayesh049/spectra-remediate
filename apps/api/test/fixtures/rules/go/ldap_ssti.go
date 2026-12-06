package sample

import (
	"fmt"
	"html/template"
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func badLdap(user string) *ldap.SearchRequest {
	// ruleid: aise.go.ldapi.tainted-filter
	return ldap.NewSearchRequest(
		"dc=example,dc=com",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		fmt.Sprintf("(uid=%s)", user),
		[]string{"dn"},
		nil,
	)
}

func okLdap() *ldap.SearchRequest {
	// ok: aise.go.ldapi.tainted-filter
	return ldap.NewSearchRequest(
		"dc=example,dc=com",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(uid=alice)",
		[]string{"dn"},
		nil,
	)
}

func badSsti(r *http.Request) (*template.Template, error) {
	// ruleid: aise.go.ssti.tainted-template
	return template.New("user").Parse(r.FormValue("tpl"))
}

func okSsti() (*template.Template, error) {
	// ok: aise.go.ssti.tainted-template
	return template.New("fixed").Parse("Hello {{.Name}}")
}
