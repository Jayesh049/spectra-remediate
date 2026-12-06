package sample

import (
	"fmt"

	"github.com/antchfx/xmlquery"
)

func bad(doc *xmlquery.Node, name string) (*xmlquery.Node, error) {
	// ruleid: aise.go.xpathi.tainted-expression
	return xmlquery.Query(doc, fmt.Sprintf("//user[@name='%s']", name))
}

func ok(doc *xmlquery.Node) (*xmlquery.Node, error) {
	// ok: aise.go.xpathi.tainted-expression
	return xmlquery.Query(doc, "//user[@name='alice']")
}
