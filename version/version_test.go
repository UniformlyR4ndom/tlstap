package version

import (
	"os"
	"regexp"
	"testing"
)

func TestOpenApiVersionMatches(t *testing.T) {
	spec, err := os.ReadFile("../doc/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}

	m := regexp.MustCompile(`(?m)^info:\n(?:  .*\n)*?  version: (\S+)$`).FindSubmatch(spec)
	if m == nil {
		t.Fatal("no info.version in doc/openapi.yaml")
	}
	if got := string(m[1]); got != Version {
		t.Errorf("doc/openapi.yaml info.version is %s, want %s (version.Version)", got, Version)
	}
}
