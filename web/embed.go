// Package web embeds the built frontend (see web/README.md, built with bun into web/dist).
package web

import "embed"

// Dist holds the built frontend assets.
//
//go:embed all:dist
var Dist embed.FS
