// Package web — страница интерфейса, встроенная в программу.
package web

import "embed"

//go:embed index.html gias.svg title.ttf bg.jpg
var Files embed.FS
