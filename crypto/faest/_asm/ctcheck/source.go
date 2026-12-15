package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const annotation = "//faest:ct"

// loop is one for or range statement of the module. first..last are the lines
// of its header, which is where the compiler attributes the back-edge.
type loop struct {
	first, last int
	problem     string // empty when the bound is a constant or a public value
}

// source is what ctcheck learns from the module's Go files for one GOARCH.
type source struct {
	root  string
	funcs map[string]string // the position (file:line) of each annotated function, by linker symbol
	// asm marks the annotated functions that have no Go body. Other annotated
	// functions may call them, and checkSFiles covers their code.
	asm   map[string]bool
	loops map[string][]loop // by canonical file name
	// problems are findings that no compiler output can add to, such as a
	// //faest:public line that names no parameter.
	problems []finding
}

// importMu serializes loadSource: go/importer reads the global build.Default.
//
//nolint:gochecknoglobals // It guards the global that the source importer reads.
var importMu sync.Mutex

// skipDir reports whether the directory name is one that the go command
// ignores.
func skipDir(name string) bool {
	return strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor"
}

// packageDirs lists the directories of the module at root that may hold a
// package, leaving out nested modules.
func packageDirs(root string) ([]string, error) {
	var dirs []string

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case !entry.IsDir():
			return nil
		case path != root && skipDir(entry.Name()):
			return filepath.SkipDir
		}

		_, statErr := os.Stat(filepath.Join(path, "go.mod"))
		if statErr == nil && path != root {
			return filepath.SkipDir
		}

		dirs = append(dirs, path)

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", root, err)
	}

	return dirs, nil
}

// pkgSource is one package of the module, parsed and, once needed, type
// checked.
type pkgSource struct {
	path    string
	files   []*ast.File
	info    *types.Info
	types   *types.Package
	checked bool
}

// loader type-checks the packages of one module. It resolves imports inside
// the module itself and hands the rest to the standard library's source
// importer.
type loader struct {
	fset  *token.FileSet
	pkgs  map[string]*pkgSource
	std   types.ImporterFrom
	sizes types.Sizes
	errs  []error
}

// Import implements types.Importer.
func (l *loader) Import(path string) (*types.Package, error) {
	return l.ImportFrom(path, "", 0)
}

// ImportFrom implements types.ImporterFrom.
func (l *loader) ImportFrom(path, dir string, mode types.ImportMode) (*types.Package, error) {
	if pkg, ok := l.pkgs[path]; ok {
		l.check(pkg)

		return pkg.types, nil
	}

	pkg, err := l.std.ImportFrom(path, dir, mode)
	if err != nil {
		return nil, fmt.Errorf("import %s: %w", path, err)
	}

	return pkg, nil
}

// check type-checks pkg unless it already is. A type error is recorded and
// checking goes on, so that loadSource reports all of them.
func (l *loader) check(pkg *pkgSource) {
	if pkg.checked {
		return
	}

	pkg.checked = true
	pkg.info = &types.Info{
		Types:        map[ast.Expr]types.TypeAndValue{},
		Instances:    nil,
		Defs:         map[*ast.Ident]types.Object{},
		Uses:         map[*ast.Ident]types.Object{},
		Implicits:    nil,
		Selections:   map[*ast.SelectorExpr]*types.Selection{},
		Scopes:       nil,
		InitOrder:    nil,
		FileVersions: nil,
	}
	conf := types.Config{
		Context:                  nil,
		GoVersion:                "",
		IgnoreFuncBodies:         false,
		FakeImportC:              false,
		Error:                    func(err error) { l.errs = append(l.errs, err) },
		Importer:                 l,
		Sizes:                    l.sizes,
		DisableUnusedImportCheck: false,
	}
	pkg.types, _ = conf.Check(pkg.path, l.fset, pkg.files, pkg.info)
}

// loadSource parses and type-checks the packages of the module at root as the
// go command builds them for linux/goarch, and collects the annotated
// functions and the loops.
func loadSource(root, modPath, goarch string, tags []string) (*source, error) {
	importMu.Lock()
	defer importMu.Unlock()

	saved := build.Default
	defer func() { build.Default = saved }()

	build.Default.GOOS = "linux"
	build.Default.GOARCH = goarch
	build.Default.CgoEnabled = false
	build.Default.BuildTags = tags
	// The source importer resolves other modules' packages by running go list
	// in this directory, so it must be the checked module and not ours.
	build.Default.Dir = root

	std, ok := importer.ForCompiler(token.NewFileSet(), "source", nil).(types.ImporterFrom)
	if !ok {
		return nil, fmt.Errorf("the source importer is not a types.ImporterFrom: %w", errUsage)
	}

	ldr := &loader{
		fset:  token.NewFileSet(),
		pkgs:  map[string]*pkgSource{},
		std:   std,
		sizes: types.SizesFor("gc", goarch),
		errs:  nil,
	}

	dirs, err := packageDirs(root)
	if err != nil {
		return nil, err
	}

	var order []*pkgSource

	for _, dir := range dirs {
		pkg, err := parseDir(ldr.fset, root, modPath, dir)
		if err != nil {
			return nil, err
		}

		if pkg != nil {
			ldr.pkgs[pkg.path] = pkg
			order = append(order, pkg)
		}
	}

	src := &source{
		root: root, funcs: map[string]string{}, asm: map[string]bool{}, loops: map[string][]loop{}, problems: nil,
	}

	for _, pkg := range order {
		ldr.check(pkg)
		src.collect(ldr.fset, pkg)
	}

	if len(ldr.errs) > 0 {
		return nil, fmt.Errorf("type-check %s for %s: %w", root, goarch, ldr.errs[0])
	}

	return src, nil
}

// parseDir parses the non-test Go files of the package in dir that the build
// context selects. It returns nil if there are none.
func parseDir(fset *token.FileSet, root, modPath, dir string) (*pkgSource, error) {
	files, err := build.Default.ImportDir(dir, 0)
	if err != nil {
		if _, noGo := errors.AsType[*build.NoGoError](err); noGo {
			return nil, nil //nolint:nilnil // No package is a result, not a failure.
		}

		return nil, fmt.Errorf("select files in %s: %w", dir, err)
	}

	path := modPath

	if rel, _ := filepath.Rel(root, dir); rel != "." {
		path += "/" + filepath.ToSlash(rel)
	}

	pkg := &pkgSource{path: path, files: nil, info: nil, types: nil, checked: false}

	for _, name := range files.GoFiles {
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}

		pkg.files = append(pkg.files, file)
	}

	return pkg, nil
}

// collect records the annotated functions and the loops of pkg.
func (s *source) collect(fset *token.FileSet, pkg *pkgSource) {
	for _, file := range pkg.files {
		name := canonical(fset.Position(file.Pos()).Filename)

		s.strayAnnotations(fset, pkg, file)

		for _, decl := range file.Decls {
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}

			pub, problem := newPubCtx(funcDecl, pkg.info)
			if problem != "" {
				s.problems = append(s.problems, s.problem(fset, pkg, funcDecl, problem))
			}

			if named, misplaced := annotationOf(funcDecl); named {
				s.addFunc(fset, pkg, funcDecl, misplaced)
			}

			if funcDecl.Body != nil {
				s.loops[name] = append(s.loops[name], pub.loopsOf(fset, funcDecl)...)
			}
		}
	}
}

// strayAnnotations reports each comment of file that names the annotation and
// is not part of a function's doc comment. A blank line between the annotation
// and the func line is the usual cause. Without this the function would go
// unchecked and without a finding.
func (s *source) strayAnnotations(fset *token.FileSet, pkg *pkgSource, file *ast.File) {
	docs := map[*ast.CommentGroup]bool{}

	for _, decl := range file.Decls {
		if funcDecl, ok := decl.(*ast.FuncDecl); ok && funcDecl.Doc != nil {
			docs[funcDecl.Doc] = true
		}
	}

	for _, group := range file.Comments {
		if docs[group] {
			continue
		}

		for _, comment := range group.List {
			if namesAnnotation(comment.Text) {
				s.problems = append(s.problems, finding{
					fn: pkg.path, arch: "", instr: "", pos: s.position(fset, comment.Pos()),
					why: annotation + " outside the doc comment of a function: it must be the last line of that comment, " +
						"with no blank line before the func line",
				})
			}
		}
	}
}

// problem returns a finding about a function that has no instruction.
func (s *source) problem(fset *token.FileSet, pkg *pkgSource, decl *ast.FuncDecl, why string) finding {
	return finding{fn: funcName(pkg.path, decl), arch: "", instr: "", pos: s.position(fset, decl.Pos()), why: why}
}

// position formats pos as file:line, with the file relative to the module.
func (s *source) position(fset *token.FileSet, pos token.Pos) string {
	where := fset.Position(pos)

	return shorten(s.root, canonical(where.Filename)) + ":" + strconv.Itoa(where.Line)
}

// shorten returns file relative to root, if it is inside.
func shorten(root, file string) string {
	rel, err := filepath.Rel(root, file)
	if err != nil || strings.HasPrefix(rel, "..") {
		return file
	}

	return filepath.ToSlash(rel)
}

// addFunc records the annotated function. misplaced is set if its doc comment
// names the annotation anywhere but on the last line. The function is checked
// all the same, so that a mistake in the comment can't switch the check off.
func (s *source) addFunc(fset *token.FileSet, pkg *pkgSource, decl *ast.FuncDecl, misplaced bool) {
	if misplaced {
		s.problems = append(s.problems, s.problem(fset, pkg, decl,
			annotation+" must be the last line of the doc comment; put a //go: directive before it"))
	}

	if decl.Body != nil {
		ast.Inspect(decl.Body, func(node ast.Node) bool {
			if lit, ok := node.(*ast.FuncLit); ok {
				s.problems = append(s.problems, finding{
					fn: funcName(pkg.path, decl), arch: "", instr: "", pos: s.position(fset, lit.Pos()),
					why: "function literals are not supported in " + annotation + " functions: " +
						"a closure that the compiler inlines can hide a branch from the loop check",
				})
			}

			return true
		})
	}

	if isGeneric(decl) {
		s.problems = append(s.problems, s.problem(fset, pkg, decl,
			"generic functions are not supported: the compiler emits shape instantiations that ctcheck cannot map back"))

		return
	}

	sym := symbol(pkg.path, decl)
	s.funcs[sym] = s.position(fset, decl.Pos())
	s.asm[sym] = decl.Body == nil
}

// namesAnnotation reports whether a comment names the annotation. Any comment
// that starts with faest:ct counts, so that a typo such as "// faest:ct" is a
// finding and not a silent opt-out.
func namesAnnotation(text string) bool {
	text = strings.TrimSpace(strings.TrimPrefix(text, "//"))

	return strings.HasPrefix(strings.ToLower(text), "faest:ct")
}

// annotationOf reports whether the function's doc comment names the
// annotation, and whether it does so anywhere but as the last line.
func annotationOf(decl *ast.FuncDecl) (bool, bool) {
	if decl.Doc == nil {
		return false, false
	}

	named, misplaced := false, false

	for idx, comment := range decl.Doc.List {
		if !namesAnnotation(comment.Text) {
			continue
		}

		named = true
		misplaced = misplaced || idx != len(decl.Doc.List)-1 || comment.Text != annotation
	}

	return named, misplaced
}

// isGeneric reports whether the function or its receiver has type parameters.
func isGeneric(decl *ast.FuncDecl) bool {
	if decl.Type.TypeParams != nil && len(decl.Type.TypeParams.List) > 0 {
		return true
	}

	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return false
	}

	switch recvType(decl).(type) {
	case *ast.IndexExpr, *ast.IndexListExpr:
		return true
	}

	return false
}

// recvType returns the receiver's type expression without pointer and
// parentheses.
func recvType(decl *ast.FuncDecl) ast.Expr {
	expr := decl.Recv.List[0].Type

	for {
		switch typ := expr.(type) {
		case *ast.StarExpr:
			expr = typ.X
		case *ast.ParenExpr:
			expr = typ.X
		default:
			return expr
		}
	}
}

// funcName is the name a finding shows for fn: pkg.Func, pkg.(*T).Method or
// pkg.T.Method, with the package's import path.
func funcName(pkgPath string, decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return pkgPath + "." + decl.Name.Name
	}

	recv, _ := recvType(decl).(*ast.Ident)
	if recv == nil {
		return pkgPath + "." + decl.Name.Name
	}

	if _, isPointer := decl.Recv.List[0].Type.(*ast.StarExpr); isPointer {
		return pkgPath + ".(*" + recv.Name + ")." + decl.Name.Name
	}

	return pkgPath + "." + recv.Name + "." + decl.Name.Name
}

// symbol is the name of the function in the compiler's output. It is funcName with the
// last element of the import path escaped the way the linker escapes it.
func symbol(pkgPath string, decl *ast.FuncDecl) string {
	return pathPrefix(pkgPath) + strings.TrimPrefix(funcName(pkgPath, decl), pkgPath)
}

// pathPrefix escapes the last element of an import path like
// cmd/internal/objabi.PathToPrefix.
func pathPrefix(path string) string {
	slash := strings.LastIndex(path, "/") + 1

	var out strings.Builder

	out.WriteString(path[:slash])

	for i := slash; i < len(path); i++ {
		char := path[i]
		if char <= ' ' || char == '.' || char == '%' || char == '"' || char >= 0x7f {
			fmt.Fprintf(&out, "%%%02x", char)

			continue
		}

		out.WriteByte(char)
	}

	return out.String()
}

// canonical returns a name for a file that the compiler's output and the
// parser agree on.
func canonical(name string) string {
	abs, err := filepath.Abs(name)
	if err != nil {
		return filepath.Clean(name)
	}

	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs
	}

	return resolved
}
