package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"sort"
	"strings"
)

const (
	publicDirective = "//faest:public"
	publicPrefix    = "lambda"
	maxExprDepth    = 16

	// A write count of one is an assignment; two stands for a write whose
	// value or timing can't be followed.
	writeOnce    = 1
	writeUnknown = 2

	notPublic = "the loop bound is neither a constant nor built from public parameters " +
		"(names that start with lambda, or a //faest:public line)"
	badShape = "only loops of the form for i := public; i < public; i += public are accepted"
	badRange = "only a range over a public integer or an array variable, with plain variables on the left, is accepted"
)

// pubCtx decides which expressions of one function hold public values. A
// value is public if it is a constant, a parameter named lambda... or listed
// in a //faest:public line, or a local variable that is set once, from a
// public value. Arithmetic, conversions, len and field selection keep a value
// public.
type pubCtx struct {
	info    *types.Info
	params  map[types.Object]bool
	inits   map[types.Object]ast.Expr
	assigns map[types.Object]int
}

// newPubCtx returns the context for decl, and a problem if a //faest:public
// line names something that is no parameter.
func newPubCtx(decl *ast.FuncDecl, info *types.Info) (*pubCtx, string) {
	ctx := &pubCtx{
		info:    info,
		params:  map[types.Object]bool{},
		inits:   map[types.Object]ast.Expr{},
		assigns: map[types.Object]int{},
	}

	marked := markedNames(decl.Doc)

	ctx.addParams(decl.Recv, marked)
	ctx.addParams(decl.Type.Params, marked)

	if decl.Body != nil {
		ctx.scan(decl.Body)
	}

	var unknown []string

	for name, found := range marked {
		if !found {
			unknown = append(unknown, name)
		}
	}

	if len(unknown) == 0 {
		return ctx, ""
	}

	sort.Strings(unknown)

	return ctx, publicDirective + " names no parameter: " + strings.Join(unknown, ", ")
}

// addParams records the public parameters of list, and sets the entry of each
// marked name that it finds.
func (c *pubCtx) addParams(list *ast.FieldList, marked map[string]bool) {
	if list == nil {
		return
	}

	for _, field := range list.List {
		for _, ident := range field.Names {
			_, isMarked := marked[ident.Name]
			if obj := c.info.Defs[ident]; obj != nil && (isMarked || strings.HasPrefix(ident.Name, publicPrefix)) {
				c.params[obj] = true
				marked[ident.Name] = true
			}
		}
	}
}

// markedNames returns the names that the //faest:public lines of a doc
// comment list. The values record whether a parameter of that name exists.
func markedNames(doc *ast.CommentGroup) map[string]bool {
	marked := map[string]bool{}

	if doc == nil {
		return marked
	}

	for _, comment := range doc.List {
		rest, ok := strings.CutPrefix(comment.Text, publicDirective+" ")
		if !ok {
			continue
		}

		for _, name := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' }) {
			marked[name] = false
		}
	}

	return marked
}

// scan records where each local variable gets its value.
func (c *pubCtx) scan(body *ast.BlockStmt) {
	ast.Inspect(body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.AssignStmt:
			c.scanAssign(node)
		case *ast.IncDecStmt:
			c.write(node.X, writeOnce)
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				c.write(node.X, writeUnknown) // The pointer can change its value.
			}
		case *ast.RangeStmt:
			c.writeDefined(node.Key, node.Tok)
			c.writeDefined(node.Value, node.Tok)
		case *ast.ValueSpec:
			for idx, ident := range node.Names {
				if obj := c.info.Defs[ident]; obj != nil && len(node.Values) == len(node.Names) {
					c.inits[obj] = node.Values[idx]
				}
			}
		}

		return true
	})
}

// scanAssign records an assignment or a short variable declaration.
func (c *pubCtx) scanAssign(stmt *ast.AssignStmt) {
	for idx, lhs := range stmt.Lhs {
		ident, isIdent := lhs.(*ast.Ident)
		if !isIdent {
			continue
		}

		obj := c.info.Defs[ident]
		if obj == nil || stmt.Tok != token.DEFINE {
			c.write(ident, writeOnce)

			continue
		}

		if len(stmt.Lhs) == len(stmt.Rhs) {
			c.inits[obj] = stmt.Rhs[idx]
		} else {
			c.assigns[obj] += writeUnknown // A call's result, which can be anything.
		}
	}
}

// writeDefined records that a range clause gives key or value its value.
func (c *pubCtx) writeDefined(expr ast.Expr, tok token.Token) {
	if expr == nil {
		return
	}

	if ident, ok := expr.(*ast.Ident); ok && tok == token.DEFINE {
		if obj := c.info.Defs[ident]; obj != nil {
			c.assigns[obj] += writeUnknown

			return
		}
	}

	c.write(expr, writeUnknown)
}

// write counts a write to the variable that expr names, if it names one.
func (c *pubCtx) write(expr ast.Expr, count int) {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}

		expr = paren.X
	}

	if ident, ok := expr.(*ast.Ident); ok {
		if obj := c.info.Uses[ident]; obj != nil {
			c.assigns[obj] += count
		}
	}
}

// public reports whether expr holds a public value.
func (c *pubCtx) public(expr ast.Expr, depth int) bool {
	if depth > maxExprDepth {
		return false
	}

	if tv, ok := c.info.Types[expr]; ok && tv.Value != nil {
		return true
	}

	switch expr := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return c.publicIdent(expr, depth)
	case *ast.BinaryExpr:
		return isArithmetic(expr.Op) && c.public(expr.X, depth+1) && c.public(expr.Y, depth+1)
	case *ast.CallExpr:
		return c.publicCall(expr, depth)
	case *ast.SelectorExpr:
		return c.publicField(expr, depth)
	}

	return false
}

// publicField reports whether sel selects a field of a public value.
func (c *pubCtx) publicField(sel *ast.SelectorExpr, depth int) bool {
	selection := c.info.Selections[sel]

	return selection != nil && selection.Kind() == types.FieldVal && c.public(sel.X, depth+1)
}

// isArithmetic reports whether op is an arithmetic operator.
func isArithmetic(op token.Token) bool {
	return slices.Contains([]token.Token{token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.SHL, token.SHR}, op)
}

// publicIdent reports whether the variable ident names holds a public value.
func (c *pubCtx) publicIdent(ident *ast.Ident, depth int) bool {
	obj := c.info.Uses[ident]
	if obj == nil || c.assigns[obj] != 0 {
		return false
	}

	if c.params[obj] {
		return true
	}

	start, ok := c.inits[obj]

	return ok && c.public(start, depth+1)
}

// publicCall reports whether the call is a conversion of, or len of, a public
// value.
func (c *pubCtx) publicCall(call *ast.CallExpr, depth int) bool {
	if tv, ok := c.info.Types[call.Fun]; ok && tv.IsType() {
		return len(call.Args) == 1 && c.public(call.Args[0], depth+1)
	}

	ident, isIdent := call.Fun.(*ast.Ident)
	if !isIdent {
		return false
	}

	builtin, isBuiltin := c.info.Uses[ident].(*types.Builtin)

	return isBuiltin && builtin.Name() == "len" && len(call.Args) == 1 && c.public(call.Args[0], depth+1)
}

// loopsOf classifies every loop of fn.
func (c *pubCtx) loopsOf(fset *token.FileSet, fn *ast.FuncDecl) []loop {
	var loops []loop

	ast.Inspect(fn.Body, func(node ast.Node) bool {
		var (
			body    *ast.BlockStmt
			problem string
		)

		switch node := node.(type) {
		case *ast.ForStmt:
			body, problem = node.Body, c.forProblem(node)
		case *ast.RangeStmt:
			body, problem = node.Body, c.rangeProblem(node)
		default:
			return true
		}

		loops = append(loops, loop{
			first:   fset.Position(node.Pos()).Line,
			last:    fset.Position(body.Lbrace).Line,
			problem: problem,
		})

		return true
	})

	return loops
}

// rangeProblem explains why a range loop is not bounded by a public value. It
// returns "" if it is.
func (c *pubCtx) rangeProblem(stmt *ast.RangeStmt) string {
	operand, ok := c.info.Types[stmt.X]
	if !ok {
		return notPublic
	}

	if !isPlain(stmt.Key) || !isPlain(stmt.Value) {
		return badRange
	}

	switch under := operand.Type.Underlying().(type) {
	case *types.Basic:
		if under.Info()&types.IsInteger != 0 && c.public(stmt.X, 0) {
			return ""
		}
	case *types.Array:
		return arrayProblem(stmt.X)
	case *types.Pointer:
		if _, isArray := under.Elem().Underlying().(*types.Array); isArray {
			return arrayProblem(stmt.X)
		}
	}

	return notPublic
}

// arrayProblem accepts the operand of a range over an array if it is a
// variable or a field, which compiles to no branch. A call, an index or a
// function literal there could.
func arrayProblem(expr ast.Expr) string {
	if !isPlain(expr) {
		return badRange
	}

	return ""
}

// isPlain reports whether expr is nil, a variable, a field of a variable, or a
// dereference or address of one. Evaluating it compiles to no branch.
func isPlain(expr ast.Expr) bool {
	switch expr := expr.(type) {
	case nil, *ast.Ident:
		return true
	case *ast.SelectorExpr:
		return isPlain(expr.X)
	case *ast.ParenExpr:
		return isPlain(expr.X)
	case *ast.StarExpr:
		return isPlain(expr.X)
	case *ast.UnaryExpr:
		return expr.Op == token.AND && isPlain(expr.X)
	}

	return false
}

// forProblem explains why a three-clause loop is not bounded by a public
// value. It returns "" if it is: one variable starts at a public value, is
// compared with a public value and changes only in the post statement.
func (c *pubCtx) forProblem(stmt *ast.ForStmt) string {
	counter, problem := c.counter(stmt.Init)
	if problem != "" {
		return problem
	}

	cond, ok := stmt.Cond.(*ast.BinaryExpr)
	if !ok || !slices.Contains([]token.Token{token.LSS, token.LEQ, token.GTR, token.GEQ, token.NEQ}, cond.Op) {
		return badShape
	}

	bound := cond.Y

	switch {
	case c.isCounter(cond.X, counter):
	case c.isCounter(cond.Y, counter):
		bound = cond.X
	default:
		return badShape
	}

	if !c.public(bound, 0) {
		return notPublic
	}

	return c.postProblem(stmt.Post, counter)
}

// counter returns the loop variable that init declares, if it starts at a
// public value and is written once, which must be in the post statement.
func (c *pubCtx) counter(init ast.Stmt) (types.Object, string) {
	start, isAssign := init.(*ast.AssignStmt)
	if !isAssign || start.Tok != token.DEFINE || len(start.Lhs) != 1 || len(start.Rhs) != 1 {
		return nil, badShape
	}

	ident, isIdent := start.Lhs[0].(*ast.Ident)
	if !isIdent {
		return nil, badShape
	}

	obj := c.info.Defs[ident]
	if obj == nil || c.assigns[obj] != writeOnce || !c.public(start.Rhs[0], 0) {
		return nil, notPublic
	}

	return obj, ""
}

// postProblem checks the post statement of a three-clause loop: it changes
// the counter by i++, i-- or i op= e, where e is public. The counter then runs
// through values that depend on public values only, so the trip count is
// public.
func (c *pubCtx) postProblem(post ast.Stmt, counter types.Object) string {
	switch post := post.(type) {
	case *ast.IncDecStmt:
		if c.isCounter(post.X, counter) {
			return ""
		}
	case *ast.AssignStmt:
		if len(post.Lhs) == 1 && len(post.Rhs) == 1 && c.isCounter(post.Lhs[0], counter) &&
			post.Tok != token.ASSIGN && post.Tok != token.DEFINE {
			if c.public(post.Rhs[0], 0) {
				return ""
			}

			return notPublic
		}
	}

	return badShape
}

// isCounter reports whether expr is the loop counter.
func (c *pubCtx) isCounter(expr ast.Expr, counter types.Object) bool {
	ident, ok := expr.(*ast.Ident)

	return ok && c.info.Uses[ident] == counter
}
