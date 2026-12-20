package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	// jumpRE matches the amd64 conditional jumps and loops: every J
	// mnemonic but JMP.
	jumpRE = regexp.MustCompile(`^(J[A-Z]+|LOOP[A-Z]*)$`)

	// publicRE matches the comment that justifies a branch, in either form.
	publicRE = regexp.MustCompile(`(//|/\*)\s*public:\s*\S`)

	// armBranchRE matches the conditional branches of arm64 and the compare
	// and branch family of s390x: BEQ, BLO, CBZ, TBNZ, CMPUBGE, CLGIJ and the
	// like.
	armBranchRE = regexp.MustCompile(`^(B(CC|CS|EQ|GE|GT|HI|HS|LE|LO|LS|LT|MI|NE|PL|VC|VS|LEU|LTU)` +
		`|CB(N?Z)W?|TBN?Z|BRC[TL]?G?|BCL?|CMPU?B(EQ|GE|GT|LE|LT|NE)|C[GL]*[IR]J)$`)
)

// isCondBranch reports whether op is a conditional branch of amd64, arm64 or
// s390x.
func isCondBranch(op string) bool {
	return (op != opJump && jumpRE.MatchString(op)) || armBranchRE.MatchString(op)
}

// checkSFiles checks every .s file below root. A conditional branch needs a
// "// public: <reason>" comment on its line, which says that the condition
// holds no secret. It returns the number of files and the findings.
//
// The macro bodies of #define lines are scanned token by token; an
// invocation that expands to a branch elsewhere is not seen.
func checkSFiles(root string) (int, []finding, error) {
	var (
		files int
		out   []finding
	)

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir():
			if path != root && skipDir(entry.Name()) {
				return filepath.SkipDir
			}

			return nil
		case filepath.Ext(path) != ".s" && filepath.Ext(path) != ".h":
			return nil
		}

		found, err := checkSFile(root, path)
		files++

		out = append(out, found...)

		return err
	})
	if err != nil {
		return 0, nil, fmt.Errorf("check .s files: %w", err)
	}

	return files, out, nil
}

// checkSFile checks one .s file.
func checkSFile(root, path string) ([]finding, error) {
	data, err := os.ReadFile(path) //nolint:gosec // The path comes from walking the module.
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}

	rel = filepath.ToSlash(rel)

	var out []finding

	for lineNo, text := range strings.Split(string(data), "\n") {
		pos := rel + ":" + strconv.Itoa(lineNo+1)
		code, comments, swallows := splitComments(text)

		switch {
		case swallows:
			out = append(out, finding{
				fn: "assembly", arch: "", instr: "", pos: pos,
				why: "a // comment that ends in a backslash ends the macro there, and the assembler drops the lines " +
					"that follow; use /* */ before a line continuation",
			})
		case publicRE.MatchString(comments):
		default:
			for _, op := range branchesIn(code) {
				out = append(out, finding{
					fn: "assembly", arch: "", instr: op, pos: pos,
					why: `conditional branch without a "// public: <reason>" or "/* public: <reason> */" comment`,
				})
			}
		}
	}

	return out, nil
}

// splitComments splits a line of assembly into its code and its comments. A
// /* */ comment ends at */, and a // comment runs to the end of the line.
// swallows is set if that // comment ends in a backslash.
func splitComments(line string) (string, string, bool) {
	var code, comments strings.Builder

	rest := line

	for {
		lineAt, blockAt := strings.Index(rest, "//"), strings.Index(rest, "/*")

		switch {
		case lineAt >= 0 && (blockAt < 0 || lineAt < blockAt):
			code.WriteString(rest[:lineAt])
			comments.WriteString(rest[lineAt:])

			return code.String(), comments.String(), strings.HasSuffix(strings.TrimRight(rest, " \t\r"), `\`)
		case blockAt >= 0:
			code.WriteString(rest[:blockAt] + " ")

			end := strings.Index(rest[blockAt+len("/*"):], "*/")
			if end < 0 {
				comments.WriteString(rest[blockAt:])

				return code.String(), comments.String(), false
			}

			stop := blockAt + len("/*") + end + len("*/")
			comments.WriteString(rest[blockAt:stop])
			rest = rest[stop:]
		default:
			code.WriteString(rest)

			return code.String(), comments.String(), false
		}
	}
}

// branchesIn returns the conditional branch mnemonics on a line of assembly
// with its comment removed. On a #define line it looks at every token.
func branchesIn(code string) []string {
	var ops []string

	for stmt := range strings.SplitSeq(code, ";") {
		ops = append(ops, branchesInStmt(stmt)...)
	}

	return ops
}

// branchesInStmt is branchesIn for one statement of a line.
func branchesInStmt(code string) []string {
	fields := strings.Fields(code)
	if len(fields) == 0 {
		return nil
	}

	if strings.HasPrefix(fields[0], "#") {
		if fields[0] != "#define" || len(fields) < 2 {
			return nil
		}

		fields = fields[2:]
	} else {
		// Drop labels, and look at the mnemonic only.
		for len(fields) > 0 && strings.HasSuffix(fields[0], ":") {
			fields = fields[1:]
		}

		if len(fields) > 1 {
			fields = fields[:1]
		}
	}

	var ops []string

	for _, f := range fields {
		if f = strings.TrimRight(f, `\;`); isCondBranch(f) {
			ops = append(ops, f)
		}
	}

	return ops
}
