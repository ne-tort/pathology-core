package cmd

import (
	"path/filepath"
	"testing"
)

// -o names a file the way every other path does: an absolute one is kept —
// joined onto the working directory it would name a path inside a path — and
// a relative one is taken from the current directory, which preRun has made
// the working directory (-D).
func TestOutputPathKeepsAnAbsolutePath(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	absolute := filepath.Join(t.TempDir(), "elsewhere", "built.json")
	if got := outputPath(absolute); got != absolute {
		t.Fatalf("an absolute -o must be kept: got %q, want %q", got, absolute)
	}
}

func TestOutputPathTakesARelativePathFromTheWorkingDirectory(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	for path, want := range map[string]string{
		"built.json":                            filepath.Join(work, "built.json"),
		"out/built.json":                        filepath.Join(work, "out", "built.json"),
		"..":                                    filepath.Dir(work),
		filepath.Join(".", "a", "..", "b.json"): filepath.Join(work, "b.json"),
	} {
		if got := outputPath(path); got != want {
			t.Errorf("-o %q: got %q, want %q", path, got, want)
		}
	}
}
