// Package docs keeps the documents true.
package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Every rule in PLAN.md section 7 must have a row, and every test in a row must
// exist.
func TestEveryRuleHasATest(t *testing.T) {
	_, section, _ := strings.Cut(read(t, "../PLAN.md"), "\n## 7. ")
	section, _, _ = strings.Cut(section, "\n## 8. ")
	var rules []string
	for _, m := range regexp.MustCompile(`(?m)^- ([A-Z]\d+)\. `).FindAllStringSubmatch(section, -1) {
		rules = append(rules, m[1])
	}
	if len(rules) < 40 {
		t.Fatalf("found only %d rules in PLAN.md", len(rules))
	}

	var rows []string
	for _, line := range strings.Split(read(t, "invariants.md"), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 5 || !regexp.MustCompile(`^ [A-Z]\d+ $`).MatchString(cells[1]) {
			continue
		}
		rule := strings.TrimSpace(cells[1])
		rows = append(rows, rule)
		dir, tests := "", 0
		for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(cells[3], -1) {
			if !strings.HasPrefix(m[1], "Test") {
				dir = m[1]
				continue
			}
			tests++
			if !hasTest(t, dir, m[1]) {
				t.Errorf("%s: there is no %s in %s", rule, m[1], dir)
			}
		}
		if tests == 0 {
			t.Errorf("%s has no test", rule)
		}
	}
	if !slices.Equal(rows, rules) {
		t.Errorf("the table has\n%v\nand PLAN.md has\n%v", rows, rules)
	}
}

func hasTest(t *testing.T, dir, name string) bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(files, func(f string) bool { return strings.Contains(read(t, f), "\nfunc "+name+"(t ") })
}

// A link to a file in this repository must lead somewhere.
func TestLinksWork(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)#]+)(#[^)]*)?\)`)
	files := []string{"../README.md", "../AGENTS.md", "../CONTRIBUTING.md", "../PLAN.md", "../SECURITY.md", "../infra/README.md", "../web/README.md"}
	for _, pattern := range []string{"*.md", "*/*.md"} {
		more, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, more...)
	}
	for _, file := range files {
		for _, m := range link.FindAllStringSubmatch(read(t, file), -1) {
			if strings.Contains(m[1], "://") || strings.HasPrefix(m[1], "mailto:") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(file), m[1])); err != nil {
				t.Errorf("%s: the link to %s is broken", file, m[1])
			}
		}
	}
}
