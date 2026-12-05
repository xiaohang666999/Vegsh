// Command splitgo splits one large Go source file into several smaller files,
// moving whole top-level declarations (with the doc comment above each) into
// the file named by a JSON rules file. It exists only as a refactoring helper
// for this repository; it is not part of the shipped program.
//
// Usage:
//
//	go run ./tools/splitgo <source.go> <outdir> <rules.json>
//
// rules.json maps output file names to declaration names:
//
//	{"scan_cache.go": ["doScan", "cachedScan"], "state.go": ["loadState"]}
//
// Anything not listed stays in the source file. Every output file keeps the
// source's build tags, package clause and import block; run goimports
// afterwards to prune unused imports.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: splitgo <source.go> <outdir> <rules.json>")
		os.Exit(2)
	}
	src, outdir, rulesPath := os.Args[1], os.Args[2], os.Args[3]

	var rules map[string][]string
	raw, err := os.ReadFile(rulesPath)
	must(err)
	must(json.Unmarshal(raw, &rules))

	owner := map[string]string{}
	for file, names := range rules {
		for _, n := range names {
			if prev, dup := owner[n]; dup {
				fmt.Fprintf(os.Stderr, "warning: %s listed in both %s and %s\n", n, prev, file)
			}
			owner[n] = file
		}
	}

	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, src, nil, parser.ParseComments)
	must(err)

	content, err := os.ReadFile(src)
	must(err)
	offset := func(p token.Pos) int { return fset.Position(p).Offset }

	// Header: build constraints + package clause + import block, verbatim.
	headerEnd := offset(af.Name.End())
	header := string(content[:headerEnd]) + "\n"
	if len(af.Imports) > 0 {
		for _, d := range af.Decls {
			if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
				if gd.Lparen.IsValid() {
					headerEnd = offset(gd.End())
				} else {
					end := offset(gd.End())
					for end < len(content) && content[end] != '\n' {
						end++
					}
					headerEnd = end
				}
				break
			}
		}
		header = string(content[:headerEnd]) + "\n"
	}

	type chunk struct {
		name string
		text string
	}
	var chunks []chunk
	var kept []chunk

	for _, d := range af.Decls {
		start := offset(d.Pos())
		end := offset(d.End())
		// doc comment travels with the decl
		switch gd := d.(type) {
		case *ast.FuncDecl:
			if gd.Doc != nil {
				start = offset(gd.Doc.Pos())
			}
		case *ast.GenDecl:
			if gd.Doc != nil {
				start = offset(gd.Doc.Pos())
			}
		}
		text := strings.TrimRight(string(content[start:end]), "\n") + "\n"

		// A GenDecl block (var ( ... ) / const ( ... )) is split per spec so
		// each named var/const can move independently.
		orig := d
		_ = orig
		if gd, ok := d.(*ast.GenDecl); ok && gd.Lparen.IsValid() {
			prefix := gd.Tok.String() + " (\n"
			for _, spec := range gd.Specs {
				ss := offset(spec.Pos())
				se := offset(spec.End())
				if vs, ok := spec.(*ast.ValueSpec); ok && vs.Doc != nil {
					ss = offset(vs.Doc.Pos())
				}
				body := strings.TrimRight(string(content[ss:se]), "\n")
				nm := specName(spec)
				chunks = append(chunks, chunk{nm, prefix + indent(body) + "\n)\n"})
			}
			continue
		}
		chunks = append(chunks, chunk{declName(d), text})
	}

	outBuf := map[string][]string{}
	sawAny := map[string]bool{}
	for _, c := range chunks {
		if file, ok := owner[c.name]; ok && c.name != "" {
			outBuf[file] = append(outBuf[file], c.text)
			sawAny[file] = true
		} else {
			kept = append(kept, c)
		}
	}
	for file, names := range rules {
		if !sawAny[file] {
			fmt.Fprintf(os.Stderr, "warning: no declarations matched for %s\n", file)
		}
		for _, n := range names {
			found := false
			for _, c := range chunks {
				if c.name == n {
					found = true
					break
				}
			}
			if !found {
				fmt.Fprintf(os.Stderr, "warning: declaration %q not found\n", n)
			}
		}
	}

	write := func(path, hdr string, parts []string) {
		out := dedupImports(hdr) + "\n" + strings.Join(parts, "\n")
		formatted, err := format.Source([]byte(out))
		if err != nil {
			// still write unformatted text so the failure is inspectable
			fmt.Fprintf(os.Stderr, "note: %s does not parse after split (will fix imports/order): %v\n", path, err)
			must(os.WriteFile(path, []byte(out), 0o644))
			return
		}
		must(os.WriteFile(path, formatted, 0o644))
	}

	names := make([]string, 0, len(outBuf))
	for f := range outBuf {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		write(filepath.Join(outdir, f), header, outBuf[f])
	}
	var keptParts []string
	for _, c := range kept {
		keptParts = append(keptParts, c.text)
	}
	write(src, header, keptParts)
	fmt.Printf("split %s: %d declarations distributed -> %v\n", src, len(chunks)-len(kept), names)
}

// dedupImports drops repeated import spec lines from a copied import block so
// splitting the same imports into several files cannot produce a redeclaration.
func dedupImports(hdr string) string {
	start := strings.Index(hdr, "import (")
	if start < 0 {
		return hdr
	}
	end := strings.Index(hdr[start:], ")")
	if end < 0 {
		return hdr
	}
	end += start
	block := hdr[start+len("import (") : end]
	seen := map[string]bool{}
	var kept []string
	for _, line := range strings.Split(block, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			kept = append(kept, line)
			continue
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		kept = append(kept, line)
	}
	return hdr[:start+len("import (")] + strings.Join(kept, "\n") + hdr[end:]
}

func indent(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) != "" {
			lines[i] = "\t" + l
		}
	}
	return strings.Join(lines, "\n")
}

func declName(d ast.Decl) string {
	switch gd := d.(type) {
	case *ast.FuncDecl:
		return gd.Name.Name
	case *ast.GenDecl:
		if len(gd.Specs) > 0 {
			return specName(gd.Specs[0])
		}
	}
	return ""
}

func specName(spec ast.Spec) string {
	switch s := spec.(type) {
	case *ast.TypeSpec:
		return s.Name.Name
	case *ast.ValueSpec:
		if len(s.Names) > 0 {
			return s.Names[0].Name
		}
	}
	return ""
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "splitgo:", err)
		os.Exit(1)
	}
}
