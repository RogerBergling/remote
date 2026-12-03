// Package web embeds the server-rendered pages and static assets.
package web

import (
	"embed"
	"io/fs"
)

// FS contains the public and admin pages plus assets.
//
//go:embed index.html admin.html assets/*
var FS embed.FS

// Assets is the subtree served at /assets/.
var Assets = mustSub("assets")

func mustSub(dir string) fs.FS {
	sub, err := fs.Sub(FS, dir)
	if err != nil {
		panic("web: " + err.Error())
	}
	return sub
}
