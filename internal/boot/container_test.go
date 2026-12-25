package boot

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestLoadParsesContainerMode(t *testing.T) {
	t.Setenv("TAILSTATE_LISTEN_ADDR", "0.0.0.0:8080")
	t.Setenv("TAILSTATE_CONTAINER", "1")
	config, err := Load("test")
	if err != nil {
		t.Fatal(err)
	}
	if !config.Container || !config.ContainerWildcardListener() {
		t.Fatalf("container mode not detected: %#v", config)
	}
	t.Setenv("TAILSTATE_CONTAINER", "maybe")
	if _, err := Load("test"); err == nil {
		t.Fatal("invalid TAILSTATE_CONTAINER was accepted")
	}
}

// TestContainerImageAndComposeDeclareContainerMode keeps the image and the
// default Compose file in sync with the diagnostics that rely on them.
func TestContainerImageAndComposeDeclareContainerMode(t *testing.T) {
	for _, path := range []string{"../../Dockerfile", "../../compose.yaml"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "TAILSTATE_CONTAINER") {
			t.Fatalf("%s does not set TAILSTATE_CONTAINER", path)
		}
	}
}

// TestREADMEImageExampleMatchesEnvExample keeps the image tag a new user copies
// from the README equal to the one .env.example pins. The two are bumped by
// hand after a release, and a forgotten README would hand out an image without
// the latest security fixes.
func TestREADMEImageExampleMatchesEnvExample(t *testing.T) {
	pinned := regexp.MustCompile(`(?m)^TAILSTATE_IMAGE=ghcr\.io/crypt0rr/tailstate:([0-9]\S*)$`)
	tags := map[string][]string{}
	for _, path := range []string{"../../README.md", "../../.env.example"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range pinned.FindAllStringSubmatch(string(data), -1) {
			tags[path] = append(tags[path], match[1])
		}
		if len(tags[path]) != 1 {
			t.Fatalf("%s pins the image tags %v, want exactly one", path, tags[path])
		}
	}
	if !slices.Equal(tags["../../README.md"], tags["../../.env.example"]) {
		t.Fatalf("README.md shows image tag %v but .env.example pins %v", tags["../../README.md"], tags["../../.env.example"])
	}
}
