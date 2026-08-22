package panel

import (
	"embed"
	"io/fs"
)

// webFS holds the dashboard.
//
// It is plain HTML, CSS and JavaScript with no build step and no dependencies.
// A framework would mean contributors need a Node toolchain and the repository
// needs a bundler before "go build" produces a working binary — a real cost
// for a project whose whole promise is one small binary you drop on a cheap
// VPS. For a dashboard of this size the framework would not have earned it.
//
//go:embed all:web
var webFS embed.FS

// assets returns the dashboard's file system, rooted at the web directory.
func assets() fs.FS {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		// Unreachable: the directory is embedded at compile time, so a failure
		// here would mean the binary was built without its own assets.
		panic("panel: embedded assets are missing: " + err.Error())
	}
	return sub
}
