//go:build !windows

package main

// ttyPath is the controlling terminal (a variable so that tests can remove it).
var ttyPath = "/dev/tty"
