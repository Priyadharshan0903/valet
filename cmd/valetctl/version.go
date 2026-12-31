package main

import (
	"fmt"
	"runtime/debug"
)

// version prints what Go recorded while building: the tag for a release or for "go
// install", and the commit for a build from a clone.
func (c *cli) version() error {
	v := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		v = info.Main.Version
	}
	fmt.Fprintln(c.stdout, "valetctl", v)
	return nil
}
