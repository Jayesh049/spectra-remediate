package sample

import (
	"plugin"
)

func bad(name string) (*plugin.Plugin, error) {
	// ruleid: aise.go.codei.tainted-plugin
	return plugin.Open("/plugins/" + name)
}

func ok() (*plugin.Plugin, error) {
	// ok: aise.go.codei.tainted-plugin
	return plugin.Open("/plugins/fixed.so")
}
