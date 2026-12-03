// Package version holds build metadata injected at link time.
package version

import "strings"

var (
	// Version is the application version.
	Version = "0.1.0-dev"
	// Commit is the Git revision the binary was built from.
	Commit = "local"
	// BuildDate is the UTC build timestamp.
	BuildDate = ""
)

// String returns a compact human-readable version string.
func String() string {
	parts := []string{Version}
	if Commit != "" && Commit != "local" {
		parts = append(parts, Commit)
	}
	if BuildDate != "" {
		parts = append(parts, BuildDate)
	}
	return strings.Join(parts, " ")
}
