package opa_codecert_harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/bundle"
	"github.com/open-policy-agent/opa/v1/compile"
	"github.com/open-policy-agent/opa/v1/plugins"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/server"
	"github.com/open-policy-agent/opa/v1/server/authorizer"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
)

type goldenFile struct {
	SchemaVersion string         `json:"schema_version"`
	Target        string         `json:"target"`
	TargetVersion string         `json:"target_version"`
	TargetCommit  string         `json:"target_commit"`
	TotalVectors  int            `json:"total_vectors"`
	AcceptVectors int            `json:"accept_vectors"`
	RejectVectors int            `json:"reject_vectors"`
	Vectors       []goldenVector `json:"vectors"`
}

type goldenVector struct {
	ID             string          `json:"id"`
	CVE            string          `json:"cve"`
	LeanAccept     bool            `json:"lean_accept"`
	ExpectedAccept bool            `json:"expected_accept"`
	LeanBit        int             `json:"lean_bit"`
	Params         json.RawMessage `json:"params"`
}

type parityRow struct {
	ID         string `json:"id"`
	CVE        string `json:"cve"`
	LeanAccept bool   `json:"lean_accept"`
	GoAccept   bool   `json:"go_accept"`
	LeanBit    int    `json:"lean_bit"`
	GoBit      int    `json:"go_bit"`
	Agreed     bool   `json:"agreed"`
}

type suiteSummary struct {
	Total  int `json:"total"`
	Agreed int `json:"agreed"`
	Accept int `json:"accept"`
	Reject int `json:"reject"`
}

type parityReport struct {
	OK                      bool                    `json:"ok"`
	TotalVectors            int                     `json:"total_vectors"`
	UniquePayloadCount      int                     `json:"unique_payload_count"`
	AgreedVectors           int                     `json:"agreed_vectors"`
	AgreementRate           float64                 `json:"agreement_rate"`
	IntegerGate20AgrGe17Tot bool                    `json:"integer_gate_20agr_ge_17tot"`
	PearsonR                float64                 `json:"pearson_r"`
	EpistemicNullNGe5       bool                    `json:"epistemic_null_n_ge_5"`
	PerSuite                map[string]suiteSummary `json:"per_suite"`
	Rows                    []parityRow             `json:"rows"`
}

func loadGoldenVectors(t *testing.T) goldenFile {
	t.Helper()
	p := os.Getenv("OPA_GOLDEN_JSON")
	if p == "" {
		p = filepath.Join("..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("SETUP_ERROR: read golden vectors %s: %v", p, err)
	}
	var doc goldenFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("SETUP_ERROR: decode golden vectors: %v", err)
	}
	return doc
}

func computePearsonR(xs, ys []int) float64 {
	n := len(xs)
	if n == 0 || n != len(ys) {
		return 0.0
	}
	var sx, sy float64
	for i := range n {
		sx += float64(xs[i])
		sy += float64(ys[i])
	}
	mx := sx / float64(n)
	my := sy / float64(n)
	var num, dx, dy float64
	for i := range n {
		vx := float64(xs[i]) - mx
		vy := float64(ys[i]) - my
		num += vx * vy
		dx += vx * vx
		dy += vy * vy
	}
	if dx == 0 || dy == 0 {
		return 0.0
	}
	return math.Round((num/math.Sqrt(dx*dy))*1e6) / 1e6
}

func roleNameOf(code int) (string, bool) {
	switch code {
	case 0:
		return "", false
	case 1:
		return "admin", true
	case 2:
		return "banned", true
	case 3:
		return "guest", true
	default:
		return "editor", true
	}
}

func elevNameOf(code int) string {
	switch code {
	case 99:
		return "admin"
	case 77:
		return "superuser"
	case 88:
		return "ops"
	default:
		return fmt.Sprintf("role_%d", code)
	}
}

func segNameOf(code int) string {
	switch code {
	case 1:
		return "system"
	case 2:
		return "authz"
	case 3:
		return "log"
	case 4:
		return "main"
	case 5:
		return "app"
	case 6:
		return "foo"
	case 7:
		return "bar"
	case 8:
		return "mask"
	case 9:
		return "systemx"
	case 10:
		return "data"
	default:
		return "example"
	}
}

func approvalNameOf(code int) string {
	switch code {
	case 1:
		return "security"
	case 2:
		return "legal"
	case 3:
		return "ops"
	case 4:
		return "qa"
	case 5:
		return "audit"
	default:
		return fmt.Sprintf("appr_%d", code)
	}
}

func tokenNameOf(code int) string {
	switch code {
	case 1:
		return "db"
	case 2:
		return "delete"
	case 3:
		return "read"
	case 4:
		return "cache"
	case 5:
		return "write"
	case 6:
		return "admin"
	default:
		return fmt.Sprintf("tok_%d", code)
	}
}

func compileOptimizedBundle(ctx context.Context, modules map[string]string, optLevel int, entrypoints ...string) (*bundle.Bundle, error) {
	roots := []string{""}
	b := &bundle.Bundle{
		Manifest: bundle.Manifest{
			Revision: "opa-codecert",
			Roots:    &roots,
		},
		Data: map[string]any{},
	}
	b.Manifest.Init()
	for name, src := range modules {
		mod, err := ast.ParseModuleWithOpts(name, src, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		b.Modules = append(b.Modules, bundle.ModuleFile{
			URL:    "/" + name,
			Path:   "/" + name,
			Raw:    []byte(src),
			Parsed: mod,
		})
	}
	var out bytes.Buffer
	compiler := compile.New().
		WithRegoVersion(ast.RegoV1).
		WithTarget(compile.TargetRego).
		WithOptimizationLevel(optLevel).
		WithEntrypoints(entrypoints...).
		WithBundle(b).
		WithOutput(&out)
	if err := compiler.Build(ctx); err != nil {
		return nil, fmt.Errorf("compile.Build(O=%d): %w", optLevel, err)
	}
	parsed, err := bundle.NewReader(&out).Read()
	if err != nil {
		return nil, fmt.Errorf("bundle.Read: %w", err)
	}
	return &parsed, nil
}

func evalLiveH1(ctx context.Context, raw json.RawMessage) (bool, error) {
	var p struct {
		RuleShape       int  `json:"rule_shape"`
		TriggerContains bool `json:"trigger_contains"`
		ElevElem        int  `json:"elev_elem"`
		QueryTarget     int  `json:"query_target"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	elev := elevNameOf(p.ElevElem)
	var singleRule string
	switch p.RuleShape {
	case 0:
		singleRule = `m[u] := ({"x"} & {"y"}) if some u in data.users`
	case 1:
		singleRule = `m[u] := {"viewer"} if some u in data.users`
	default:
		singleRule = `m[u] := {r | some r in ["viewer"]} if some u in data.users`
	}
	appRego := fmt.Sprintf(`package app
import rego.v1
%s
m.alice contains %q if input.trigger == true
`, singleRule, elev)
	gateRego := fmt.Sprintf(`package gate
import rego.v1
default decision := "allow"
decision := "deny" if %q in ({"a"} & {"b"})
`, elev)

	store := inmem.NewFromObject(map[string]any{
		"users": []any{"alice", "bob"},
	})
	rsApp, err := rego.New(
		rego.Query("data.app.m"),
		rego.Module("app.rego", appRego),
		rego.Module("gate.rego", gateRego),
		rego.Store(store),
		rego.Input(map[string]any{"trigger": p.TriggerContains}),
	).Eval(ctx)
	if err != nil || len(rsApp) == 0 {
		return false, fmt.Errorf("app eval err=%v len=%d", err, len(rsApp))
	}
	mDoc, ok := rsApp[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return false, fmt.Errorf("unexpected app.m value %T", rsApp[0].Expressions[0].Value)
	}

	if p.QueryTarget == 0 {
		rsGate, err := rego.New(
			rego.Query("data.gate.decision"),
			rego.Module("gate.rego", gateRego),
			rego.Input(map[string]any{}),
		).Eval(ctx)
		if err != nil || len(rsGate) == 0 {
			return false, fmt.Errorf("gate eval err=%v", err)
		}
		dec, _ := rsGate[0].Expressions[0].Value.(string)
		return dec == "allow", nil
	}

	hasElem := func(user, target string) bool {
		rawSlice, exists := mDoc[user]
		if !exists {
			return false
		}
		arr, ok := rawSlice.([]any)
		if !ok {
			return false
		}
		for _, item := range arr {
			if s, ok := item.(string); ok && s == target {
				return true
			}
		}
		return false
	}
	switch p.QueryTarget {
	case 1:
		return hasElem("alice", elev), nil
	case 2:
		return hasElem("bob", elev), nil
	default:
		return hasElem("bob", "viewer"), nil
	}
}

func h2ModuleForVariant(variant int) string {
	switch variant {
	case 0:
		return `package policy
import rego.v1
default allow := false
allow if {
	role := input.user.role
	not role == "banned"
}
`
	case 1:
		return `package policy
import rego.v1
default allow := false
allow if {
	r := input.user.role
	y := r
	not y == "banned"
}
`
	case 2:
		return `package policy
import rego.v1
default allow := false
allow if {
	not_banned(input.user.role)
}
not_banned(u) if {
	not u == "banned"
}
`
	case 3:
		return `package policy
import rego.v1
default allow := false
allow if {
	role := input.user.role
	role != "guest"
	not role == "banned"
}
`
	default:
		return `package policy
import rego.v1
default allow := false
allow if {
	not input.user.role == "banned"
}
`
	}
}

func evalLiveH2(ctx context.Context, raw json.RawMessage, optCache map[int]*bundle.Bundle) (bool, error) {
	var p struct {
		Variant int `json:"variant"`
		RoleVal int `json:"role_val"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	optBundle, ok := optCache[p.Variant]
	if !ok {
		var err error
		optBundle, err = compileOptimizedBundle(
			ctx,
			map[string]string{"policy.rego": h2ModuleForVariant(p.Variant)},
			2,
			"policy/allow",
		)
		if err != nil {
			return false, err
		}
		optCache[p.Variant] = optBundle
	}
	inp := map[string]any{}
	if role, present := roleNameOf(p.RoleVal); present {
		inp["user"] = map[string]any{"role": role}
	}
	rs, err := rego.New(
		rego.Query("data.policy.allow"),
		rego.ParsedBundle("opt", optBundle),
		rego.Input(inp),
	).Eval(ctx)
	if err != nil {
		return false, err
	}
	if len(rs) == 0 {
		return false, nil
	}
	b, _ := rs[0].Expressions[0].Value.(bool)
	return b, nil
}

const h3PolicySrc = `package authz
import rego.v1

default allow := false
allow if not deny

deny if input.user.disabled
deny if input.user.locked
deny if {
	some r in input.user.roles
	r == "banned"
}

default audit_ok := false
audit_ok if not suspicious

suspicious if input.request.method == "DELETE"
suspicious if input.request.path[0] == "admin"
`

func evalLiveH3(ctx context.Context, raw json.RawMessage, optBundle *bundle.Bundle) (bool, error) {
	var p struct {
		EP           int  `json:"ep"`
		Disabled     bool `json:"disabled"`
		Locked       bool `json:"locked"`
		Banned       bool `json:"banned"`
		MethodDelete bool `json:"method_delete"`
		PathAdmin    bool `json:"path_admin"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	roles := []string{"viewer"}
	if p.Banned {
		roles = append(roles, "banned")
	}
	method := "GET"
	if p.MethodDelete {
		method = "DELETE"
	}
	pathSeg := "users"
	if p.PathAdmin {
		pathSeg = "admin"
	}
	inp := map[string]any{
		"user": map[string]any{
			"disabled": p.Disabled,
			"locked":   p.Locked,
			"roles":    roles,
		},
		"request": map[string]any{
			"method": method,
			"path":   []string{pathSeg},
		},
	}
	q := "data.authz.allow"
	if p.EP != 0 {
		q = "data.authz.audit_ok"
	}
	rs, err := rego.New(
		rego.Query(q),
		rego.ParsedBundle("opt", optBundle),
		rego.Input(inp),
	).Eval(ctx)
	if err != nil {
		return false, err
	}
	if len(rs) == 0 {
		return false, nil
	}
	b, _ := rs[0].Expressions[0].Value.(bool)
	return b, nil
}

func h4ServerConfig(cfgID int) []byte {
	switch cfgID {
	case 0:
		return []byte(`{}`)
	case 1:
		return []byte(`{"server":{"apis":{"policy":{"allowed_packages":["system.log"]}}}}`)
	case 2:
		return []byte(`{"server":{"apis":{"policy":{"allowed_packages":["system"]}}}}`)
	case 3:
		return []byte(`{"server":{"apis":{"policy":{"protected_packages":["system","authz"]}}}}`)
	case 4:
		return []byte(`{"server":{"apis":{"policy":{"protected_packages":["system.authz.foo"],"allowed_packages":["system.authz"]}}}}`)
	default:
		return []byte(`{"server":{"apis":{"policy":{"protected_packages":[]}}}}`)
	}
}

func evalLiveH4(ctx context.Context, raw json.RawMessage) (bool, error) {
	var p struct {
		CfgID int   `json:"cfg_id"`
		Path  []int `json:"path"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	store := inmem.New()
	mgr, err := plugins.New(h4ServerConfig(p.CfgID), "opa-codecert", store)
	if err != nil {
		return false, fmt.Errorf("plugins.New: %w", err)
	}
	srv, err := server.New().
		WithStore(store).
		WithManager(mgr).
		Init(ctx)
	if err != nil {
		return false, fmt.Errorf("server.Init: %w", err)
	}
	segs := make([]string, len(p.Path))
	for i, c := range p.Path {
		segs[i] = segNameOf(c)
	}
	pkgDecl := strings.Join(segs, ".")
	modBody := fmt.Sprintf("package %s\nimport rego.v1\nallow := true\n", pkgDecl)
	req := httptest.NewRequest(http.MethodPut, "/v1/policies/testmod", strings.NewReader(modBody))
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec.Code == http.StatusOK, nil
}

func evalLiveH5(ctx context.Context, raw json.RawMessage) (bool, error) {
	var p struct {
		Super []int `json:"super"`
		Sub   []int `json:"sub"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	supArr := make([]string, len(p.Super))
	for i, c := range p.Super {
		supArr[i] = approvalNameOf(c)
	}
	var setExpr string
	if len(p.Sub) == 0 {
		setExpr = "set()"
	} else {
		quoted := make([]string, len(p.Sub))
		for i, c := range p.Sub {
			quoted[i] = fmt.Sprintf("%q", approvalNameOf(c))
		}
		setExpr = "{" + strings.Join(quoted, ", ") + "}"
	}
	policy := fmt.Sprintf(`package poc
import rego.v1
default allow := false
allow if object.subset(input.approvals, %s)
`, setExpr)
	rs, err := rego.New(
		rego.Query("data.poc.allow"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{"approvals": supArr}),
	).Eval(ctx)
	if err != nil || len(rs) == 0 {
		return false, fmt.Errorf("h5 eval err=%v", err)
	}
	b, _ := rs[0].Expressions[0].Value.(bool)
	return b, nil
}

func bytesToStr(bs []int) string {
	buf := make([]byte, len(bs))
	for i, v := range bs {
		buf[i] = byte(v)
	}
	return string(buf)
}

func evalLiveH6(ctx context.Context, raw json.RawMessage) (bool, error) {
	var p struct {
		Delim int   `json:"delim"`
		Pat   []int `json:"pat"`
		Val   []int `json:"val"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	delimStr := string([]byte{byte(p.Delim)})
	patStr := bytesToStr(p.Pat)
	valStr := bytesToStr(p.Val)
	policy := fmt.Sprintf(`package poc
import rego.v1
deny contains "blocked" if glob.match(%q, [%q], input.filename)
`, patStr, delimStr)
	rs, err := rego.New(
		rego.Query("data.poc.deny"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{"filename": valStr}),
	).Eval(ctx)
	if err != nil || len(rs) == 0 {
		return false, fmt.Errorf("h6 eval err=%v", err)
	}
	arr, ok := rs[0].Expressions[0].Value.([]any)
	if !ok {
		return false, fmt.Errorf("unexpected deny type %T", rs[0].Expressions[0].Value)
	}
	return len(arr) > 0, nil
}

func evalLiveH7(ctx context.Context, raw json.RawMessage) (bool, error) {
	var p struct {
		Items [][]int `json:"items"`
		Query []int   `json:"query"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	reqs := make([]map[string]any, len(p.Items))
	for i, pair := range p.Items {
		reqs[i] = map[string]any{
			"resource": tokenNameOf(pair[0]),
			"action":   tokenNameOf(pair[1]),
		}
	}
	policy := fmt.Sprintf(`package poc
import rego.v1
default hit := false
requested := {[r.resource, r.action]: true | some r in input.requests}
hit if requested[[%q, %q]]
`, tokenNameOf(p.Query[0]), tokenNameOf(p.Query[1]))
	rs, err := rego.New(
		rego.Query("data.poc.hit"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{"requests": reqs}),
	).Eval(ctx)
	if err != nil || len(rs) == 0 {
		return false, fmt.Errorf("h7 eval err=%v", err)
	}
	b, _ := rs[0].Expressions[0].Value.(bool)
	return b, nil
}

func m1PolicyForOutcome(outcomeCode, variant int) string {
	switch outcomeCode {
	case 0:
		// Undefined / empty ResultSet (no default, rule body unsatisfied)
		if variant == 1 {
			return fmt.Sprintf("package system.authz\nimport rego.v1\nallow if { input.method == \"NEVER_%d\" }\n", variant)
		}
		if variant == 2 {
			return "package system.authz\nimport rego.v1\nallow if { role := input.identity; role == \"ghost\" }\n"
		}
		if variant == 3 {
			return "package system.authz\nimport rego.v1\nallow if { input.path[0] == \"nonexistent\" }\n"
		}
		return "package system.authz\nimport rego.v1\nallow if { false }\n"
	case 1:
		return fmt.Sprintf("package system.authz\nimport rego.v1\nallow := true if { %d == %d }\n", variant, variant)
	case 2:
		return fmt.Sprintf("package system.authz\nimport rego.v1\ndefault allow := false\nallow if { input.method == \"NONE_%d\" }\n", variant)
	case 3:
		return fmt.Sprintf("package system.authz\nimport rego.v1\nallow := {\"allowed\": true, \"reason\": \"ok_%d\"}\n", variant)
	case 4:
		return fmt.Sprintf("package system.authz\nimport rego.v1\nallow := {\"allowed\": false, \"reason\": \"denied_%d\"}\n", variant)
	case 5:
		return "package system.authz\nimport rego.v1\nallow := {\"other\": true}\n"
	default:
		if variant == 1 {
			return "package system.authz\nimport rego.v1\nallow := 1\n"
		}
		return "package system.authz\nimport rego.v1\nallow := \"true\"\n"
	}
}

func evalLiveM1(raw json.RawMessage) (bool, error) {
	var p struct {
		OutcomeCode   int `json:"outcome_code"`
		PolicyVariant int `json:"policy_variant"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return false, err
	}
	src := m1PolicyForOutcome(p.OutcomeCode, p.PolicyVariant)
	mod, err := ast.ParseModuleWithOpts("authz.rego", src, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		return false, err
	}
	compiler := ast.NewCompiler()
	compiler.Compile(map[string]*ast.Module{"authz.rego": mod})
	if compiler.Failed() {
		return false, compiler.Errors
	}
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	authzHandler := authorizer.NewBasic(
		inner,
		func() *ast.Compiler { return compiler },
		inmem.New(),
		authorizer.Decision(func() ast.Ref { return ast.MustParseRef("data.system.authz.allow") }),
	)
	req := httptest.NewRequest(http.MethodGet, "/v1/data/app", nil)
	rec := httptest.NewRecorder()
	authzHandler.ServeHTTP(rec, req)
	return rec.Code == http.StatusOK, nil
}

func TestGoldenVectorsParity(t *testing.T) {
	ctx := context.Background()
	doc := loadGoldenVectors(t)
	if doc.TotalVectors < 160 || len(doc.Vectors) != doc.TotalVectors {
		t.Fatalf("SETUP_ERROR: expected >= 160 vectors matching total_vectors, got total=%d len=%d", doc.TotalVectors, len(doc.Vectors))
	}

	// Precompile H2 variants and H3 2-entrypoint bundle once for speed (real OPA compile.New()).
	h2OptCache := make(map[int]*bundle.Bundle)
	h3OptBundle, err := compileOptimizedBundle(
		ctx,
		map[string]string{"authz.rego": h3PolicySrc},
		1,
		"authz/allow", "authz/audit_ok",
	)
	if err != nil {
		t.Fatalf("SETUP_ERROR: compile H3 optimized bundle: %v", err)
	}

	uniquePayloads := make(map[string]struct{}, len(doc.Vectors))
	rows := make([]parityRow, 0, len(doc.Vectors))
	perSuite := make(map[string]suiteSummary)
	xs := make([]int, 0, len(doc.Vectors))
	ys := make([]int, 0, len(doc.Vectors))
	agreed := 0
	mismatches := 0

	for _, vec := range doc.Vectors {
		key := vec.CVE + ":" + string(vec.Params)
		uniquePayloads[key] = struct{}{}

		var goAccept bool
		var evalErr error
		switch vec.CVE {
		case "H1":
			goAccept, evalErr = evalLiveH1(ctx, vec.Params)
		case "H2":
			goAccept, evalErr = evalLiveH2(ctx, vec.Params, h2OptCache)
		case "H3":
			goAccept, evalErr = evalLiveH3(ctx, vec.Params, h3OptBundle)
		case "H4":
			goAccept, evalErr = evalLiveH4(ctx, vec.Params)
		case "H5":
			goAccept, evalErr = evalLiveH5(ctx, vec.Params)
		case "H6":
			goAccept, evalErr = evalLiveH6(ctx, vec.Params)
		case "H7":
			goAccept, evalErr = evalLiveH7(ctx, vec.Params)
		case "M1":
			goAccept, evalErr = evalLiveM1(vec.Params)
		default:
			t.Fatalf("SETUP_ERROR: unknown suite %s", vec.CVE)
		}
		if evalErr != nil {
			t.Fatalf("SETUP_ERROR: vector %s (%s) failed: %v", vec.ID, vec.CVE, evalErr)
		}

		goBit := 0
		if goAccept {
			goBit = 1
		}
		leanBit := 0
		if vec.LeanAccept {
			leanBit = 1
		}
		okMatch := (goAccept == vec.LeanAccept) && (goAccept == vec.ExpectedAccept) && (leanBit == vec.LeanBit)
		if !okMatch {
			mismatches++
			t.Errorf("FAIL_PARITY_MISMATCH id=%s cve=%s lean=%v expected=%v go=%v params=%s",
				vec.ID, vec.CVE, vec.LeanAccept, vec.ExpectedAccept, goAccept, string(vec.Params))
		} else {
			agreed++
		}

		xs = append(xs, leanBit)
		ys = append(ys, goBit)
		st := perSuite[vec.CVE]
		st.Total++
		if okMatch {
			st.Agreed++
		}
		if goAccept {
			st.Accept++
		} else {
			st.Reject++
		}
		perSuite[vec.CVE] = st
		rows = append(rows, parityRow{
			ID:         vec.ID,
			CVE:        vec.CVE,
			LeanAccept: vec.LeanAccept,
			GoAccept:   goAccept,
			LeanBit:    leanBit,
			GoBit:      goBit,
			Agreed:     okMatch,
		})
	}

	tot := len(doc.Vectors)
	rVal := computePearsonR(xs, ys)
	rep := parityReport{
		OK:                      mismatches == 0 && agreed == tot && len(uniquePayloads) == tot && rVal == 1.0,
		TotalVectors:            tot,
		UniquePayloadCount:      len(uniquePayloads),
		AgreedVectors:           agreed,
		AgreementRate:           math.Round((float64(agreed)/float64(tot))*1e6) / 1e6,
		IntegerGate20AgrGe17Tot: 20*agreed >= 17*tot,
		PearsonR:                rVal,
		EpistemicNullNGe5:       tot >= 5,
		PerSuite:                perSuite,
		Rows:                    rows,
	}

	if outPath := os.Getenv("OPA_PARITY_REPORT"); outPath != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatalf("SETUP_ERROR: marshal parity report: %v", err)
		}
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("SETUP_ERROR: write parity report: %v", err)
		}
	}

	t.Logf("PARITY_SUMMARY checked_vectors=%d unique_payloads=%d agreed=%d agreement_rate=%.6f pearson_r=%.6f mismatches=%d",
		tot, len(uniquePayloads), agreed, rep.AgreementRate, rep.PearsonR, mismatches)

	if len(uniquePayloads) != tot {
		t.Fatalf("FAIL_PARITY_MISMATCH duplicate payloads: unique=%d total=%d", len(uniquePayloads), tot)
	}
	if mismatches > 0 {
		t.Fatalf("FAIL_PARITY_MISMATCH total_mismatches=%d", mismatches)
	}
}
