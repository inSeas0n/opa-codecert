package opa_codecert_harness

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/plugins"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/server"
	"github.com/open-policy-agent/opa/v1/server/authorizer"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
)

// TestWitnessH1_InternedEmptySetLeak verifies GHSA-3286-9922-cjp3:
// evaluating a policy with a single-value set rule (from disjoint &) and a contains rule
// at the same reference must NOT mutate the process-wide interned empty set or leak to bob.
func TestWitnessH1_InternedEmptySetLeak(t *testing.T) {
	ctx := context.Background()
	appRego := `package app
import rego.v1
m[u] := ({"x"} & {"y"}) if some u in data.users
m.alice contains "admin" if input.feature == "x"
`
	gateRego := `package gate
import rego.v1
default decision := "allow"
decision := "deny" if "admin" in ({"a"} & {"b"})
`
	store := inmem.NewFromObject(map[string]any{"users": []any{"alice", "bob"}})

	// Step 1: baseline gate must be "allow"
	rs1, err := rego.New(
		rego.Query("data.gate.decision"),
		rego.Module("gate.rego", gateRego),
		rego.Input(map[string]any{}),
	).Eval(ctx)
	if err != nil || len(rs1) == 0 || rs1[0].Expressions[0].Value != "allow" {
		t.Fatalf("POSITIVE_CONTROL_FAILED: baseline gate expected allow, got %v err=%v", rs1, err)
	}

	// Step 2: evaluate tenant app policy mixing disjoint & with contains "admin"
	rsApp, err := rego.New(
		rego.Query("data.app.m"),
		rego.Module("app.rego", appRego),
		rego.Module("gate.rego", gateRego),
		rego.Store(store),
		rego.Input(map[string]any{"feature": "x"}),
	).Eval(ctx)
	if err != nil || len(rsApp) == 0 {
		t.Fatalf("SETUP_ERROR: app eval failed: %v", err)
	}
	mDoc, _ := rsApp[0].Expressions[0].Value.(map[string]any)
	bobRoles, _ := mDoc["bob"].([]any)

	// Step 3: re-evaluate unrelated gate policy
	rs3, err := rego.New(
		rego.Query("data.gate.decision"),
		rego.Module("gate.rego", gateRego),
		rego.Input(map[string]any{}),
	).Eval(ctx)
	if err != nil || len(rs3) == 0 {
		t.Fatalf("SETUP_ERROR: post-trigger gate eval failed: %v", err)
	}
	afterGate, _ := rs3[0].Expressions[0].Value.(string)
	if afterGate != "allow" || len(bobRoles) != 0 {
		t.Fatalf("WITNESS_H1_INTERNED_EMPTY_SET_LEAK: gate=%q (want allow) bobRoles=%v (want empty)", afterGate, bobRoles)
	}
}

// TestWitnessH2_PartialEvalDroppedDefinedCheck verifies GHSA-9fg8-2894-vcxm:
// -O=2 optimized policy must reject missing input.user.role identically to unoptimized Rego.
func TestWitnessH2_PartialEvalDroppedDefinedCheck(t *testing.T) {
	ctx := context.Background()
	src := h2ModuleForVariant(0)

	// Positive control: admin allowed, missing denied unoptimized
	rsUnopt, err := rego.New(
		rego.Query("data.policy.allow"),
		rego.Module("policy.rego", src),
		rego.Input(map[string]any{}),
	).Eval(ctx)
	if err != nil || len(rsUnopt) == 0 || rsUnopt[0].Expressions[0].Value != false {
		t.Fatalf("POSITIVE_CONTROL_FAILED: unoptimized missing role expected false, got %v err=%v", rsUnopt, err)
	}

	optBundle, err := compileOptimizedBundle(ctx, map[string]string{"policy.rego": src}, 2, "policy/allow")
	if err != nil {
		t.Fatalf("SETUP_ERROR: compile -O=2 failed: %v", err)
	}

	rsAdmin, err := rego.New(
		rego.Query("data.policy.allow"),
		rego.ParsedBundle("opt", optBundle),
		rego.Input(map[string]any{"user": map[string]any{"role": "admin"}}),
	).Eval(ctx)
	if err != nil || len(rsAdmin) == 0 || rsAdmin[0].Expressions[0].Value != true {
		t.Fatalf("POSITIVE_CONTROL_FAILED: optimized admin expected true, got %v err=%v", rsAdmin, err)
	}

	rsMissing, err := rego.New(
		rego.Query("data.policy.allow"),
		rego.ParsedBundle("opt", optBundle),
		rego.Input(map[string]any{}),
	).Eval(ctx)
	if err != nil || len(rsMissing) == 0 {
		t.Fatalf("SETUP_ERROR: optimized missing role eval err=%v", err)
	}
	if rsMissing[0].Expressions[0].Value != false {
		t.Fatalf("WITNESS_H2_PARTIAL_EVAL_DROPPED_DEFINED_CHECK: -O=2 allowed missing input.user.role (got %v, want false)",
			rsMissing[0].Expressions[0].Value)
	}
}

// TestWitnessH3_MultiEntrypointNegationCollision verifies GHSA-23v7-jj5x-3vqm:
// optimizing two entrypoints (-O=1 -e authz/allow -e authz/audit_ok) must keep distinct negation support rules.
func TestWitnessH3_MultiEntrypointNegationCollision(t *testing.T) {
	ctx := context.Background()
	optBundle, err := compileOptimizedBundle(
		ctx,
		map[string]string{"authz.rego": h3PolicySrc},
		1,
		"authz/allow", "authz/audit_ok",
	)
	if err != nil {
		t.Fatalf("SETUP_ERROR: compile multi-entrypoint bundle: %v", err)
	}

	// Positive control: active user sending GET /users is allowed
	rsOk, err := rego.New(
		rego.Query("data.authz.allow"),
		rego.ParsedBundle("opt", optBundle),
		rego.Input(map[string]any{
			"user":    map[string]any{"disabled": false, "locked": false, "roles": []string{"viewer"}},
			"request": map[string]any{"method": "GET", "path": []string{"users"}},
		}),
	).Eval(ctx)
	if err != nil || len(rsOk) == 0 || rsOk[0].Expressions[0].Value != true {
		t.Fatalf("POSITIVE_CONTROL_FAILED: active user expected true, got %v err=%v", rsOk, err)
	}

	// Witness: disabled user sending benign GET /users MUST be denied by authz/allow
	rsDisabled, err := rego.New(
		rego.Query("data.authz.allow"),
		rego.ParsedBundle("opt", optBundle),
		rego.Input(map[string]any{
			"user":    map[string]any{"disabled": true, "locked": false, "roles": []string{"viewer"}},
			"request": map[string]any{"method": "GET", "path": []string{"users"}},
		}),
	).Eval(ctx)
	if err != nil || len(rsDisabled) == 0 {
		t.Fatalf("SETUP_ERROR: disabled user eval err=%v", err)
	}
	if rsDisabled[0].Expressions[0].Value != false {
		t.Fatalf("WITNESS_H3_MULTI_ENTRYPOINT_NEGATION_COLLISION: disabled user got allow=%v (evaluated audit_ok's negation instead of deny)",
			rsDisabled[0].Expressions[0].Value)
	}
}

// TestWitnessH4_PolicyApiSystemTakeover verifies GHSA-vr2q-gvqr-8546:
// Policy API under default configuration must reject PUT package system.authz with HTTP 400
// while still allowing PUT package app.authz with HTTP 200.
func TestWitnessH4_PolicyApiSystemTakeover(t *testing.T) {
	ctx := context.Background()
	store := inmem.New()
	mgr, err := plugins.New([]byte(`{}`), "opa-codecert-h4", store)
	if err != nil {
		t.Fatalf("SETUP_ERROR: plugins.New: %v", err)
	}
	srv, err := server.New().WithStore(store).WithManager(mgr).Init(ctx)
	if err != nil {
		t.Fatalf("SETUP_ERROR: server.Init: %v", err)
	}

	// Positive control: benign app package succeeds with HTTP 200
	reqApp := httptest.NewRequest(http.MethodPut, "/v1/policies/app/ok", strings.NewReader("package app.authz\nimport rego.v1\nallow := true\n"))
	recApp := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recApp, reqApp)
	if recApp.Code != http.StatusOK {
		t.Fatalf("POSITIVE_CONTROL_FAILED: PUT package app.authz expected 200, got %d", recApp.Code)
	}

	// Witness: PUT package system.authz MUST be rejected with HTTP 400
	reqSys := httptest.NewRequest(http.MethodPut, "/v1/policies/app/takeover", strings.NewReader("package system.authz\nimport rego.v1\nallow := true\n"))
	recSys := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recSys, reqSys)
	if recSys.Code != http.StatusBadRequest {
		t.Fatalf("WITNESS_H4_POLICY_API_SYSTEM_TAKEOVER: PUT package system.authz returned HTTP %d (want 400)", recSys.Code)
	}
}

// TestWitnessH5_ObjectSubsetRepeatedElement verifies GHSA-j899-53v3-qr3r:
// object.subset(["security", "security"], {"security", "legal"}) must evaluate to false.
func TestWitnessH5_ObjectSubsetRepeatedElement(t *testing.T) {
	ctx := context.Background()
	policy := `package poc
import rego.v1
default allow := false
allow if object.subset(input.approvals, {"security", "legal"})
`
	// Positive control: both approvals present -> true
	rsPos, err := rego.New(
		rego.Query("data.poc.allow"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{"approvals": []string{"security", "legal"}}),
	).Eval(ctx)
	if err != nil || len(rsPos) == 0 || rsPos[0].Expressions[0].Value != true {
		t.Fatalf("POSITIVE_CONTROL_FAILED: valid approvals expected true, got %v err=%v", rsPos, err)
	}

	// Witness: repeated "security" must NOT satisfy {"security", "legal"}
	rsDup, err := rego.New(
		rego.Query("data.poc.allow"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{"approvals": []string{"security", "security"}}),
	).Eval(ctx)
	if err != nil || len(rsDup) == 0 {
		t.Fatalf("SETUP_ERROR: repeated array eval err=%v", err)
	}
	if rsDup[0].Expressions[0].Value != false {
		t.Fatalf("WITNESS_H5_OBJECT_SUBSET_REPEATED_ELEM_BYPASS: repeated [security,security] satisfied {security,legal}")
	}
}

// TestWitnessH6_GlobMatchIndexerBackslashSkip verifies GHSA-5g9p-48c5-fv9h:
// deny rule using glob.match("*.exe", [], input.filename) must NOT be skipped on "setup\\.exe".
func TestWitnessH6_GlobMatchIndexerBackslashSkip(t *testing.T) {
	ctx := context.Background()
	policy := `package poc
import rego.v1
deny contains "executables are not allowed" if glob.match("*.exe", [], input.filename)
`
	// Positive control: plain "setup.exe" denied
	rsPlain, err := rego.New(
		rego.Query("data.poc.deny"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{"filename": "setup.exe"}),
	).Eval(ctx)
	if err != nil || len(rsPlain) == 0 {
		t.Fatalf("POSITIVE_CONTROL_FAILED: plain setup.exe eval err=%v", err)
	}
	if arr, _ := rsPlain[0].Expressions[0].Value.([]any); len(arr) != 1 {
		t.Fatalf("POSITIVE_CONTROL_FAILED: plain setup.exe expected 1 deny, got %v", arr)
	}

	// Witness: "setup\\.exe" MUST still trigger deny under default rule indexing
	rsEsc, err := rego.New(
		rego.Query("data.poc.deny"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{"filename": `setup\.exe`}),
	).Eval(ctx)
	if err != nil || len(rsEsc) == 0 {
		t.Fatalf("SETUP_ERROR: backslash filename eval err=%v", err)
	}
	if arr, _ := rsEsc[0].Expressions[0].Value.([]any); len(arr) != 1 {
		t.Fatalf("WITNESS_H6_GLOB_MATCH_INDEXER_BACKSLASH_SKIP: rule indexer skipped deny on setup\\.exe (got %v)", arr)
	}
}

// TestWitnessH7_ObjComprehensionCollisionKeyDrop verifies GHSA-3vxw-p2w9-mgrj:
// repeating a colliding decoy key ["delete","db"] must NOT drop ["db","delete"] from lookups.
func TestWitnessH7_ObjComprehensionCollisionKeyDrop(t *testing.T) {
	ctx := context.Background()
	policy := `package poc
import rego.v1
requested := {[r.resource, r.action]: true | some r in input.requests}
deny contains "deleting the db is not allowed" if requested[["db", "delete"]]
`
	// Positive control: single target denied
	rsSingle, err := rego.New(
		rego.Query("data.poc.deny"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{
			"requests": []map[string]any{{"resource": "db", "action": "delete"}},
		}),
	).Eval(ctx)
	if err != nil || len(rsSingle) == 0 {
		t.Fatalf("POSITIVE_CONTROL_FAILED: single db/delete err=%v", err)
	}
	if arr, _ := rsSingle[0].Expressions[0].Value.([]any); len(arr) != 1 {
		t.Fatalf("POSITIVE_CONTROL_FAILED: single db/delete expected 1 deny, got %v", arr)
	}

	// Witness: decoy-target-decoy ordering MUST preserve ["db", "delete"] lookup
	rsColl, err := rego.New(
		rego.Query("data.poc.deny"),
		rego.Module("poc.rego", policy),
		rego.Input(map[string]any{
			"requests": []map[string]any{
				{"resource": "delete", "action": "db"},
				{"resource": "db", "action": "delete"},
				{"resource": "delete", "action": "db"},
			},
		}),
	).Eval(ctx)
	if err != nil || len(rsColl) == 0 {
		t.Fatalf("SETUP_ERROR: colliding requests eval err=%v", err)
	}
	if arr, _ := rsColl[0].Expressions[0].Value.([]any); len(arr) != 1 {
		t.Fatalf("WITNESS_H7_OBJ_COMPREHENSION_COLLISION_KEY_DROP: lookup missed [db,delete] after decoy repeat (got %v)", arr)
	}
}

// TestWitnessM1_AuthorizerUndefinedFailOpen verifies MUTANT-DEFAULT-DENY-PARTIAL-EVAL:
// authorizer.Basic.ServeHTTP must fail closed (HTTP 500) on empty/undefined ResultSet
// while still allowing explicit allow := true (HTTP 200).
func TestWitnessM1_AuthorizerUndefinedFailOpen(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Positive control: allow := true returns HTTP 200
	modAllow := ast.MustParseModuleWithOpts("package system.authz\nimport rego.v1\nallow := true\n", ast.ParserOptions{RegoVersion: ast.RegoV1})
	cAllow := ast.NewCompiler()
	cAllow.Compile(map[string]*ast.Module{"allow.rego": modAllow})
	hAllow := authorizer.NewBasic(inner, func() *ast.Compiler { return cAllow }, inmem.New(),
		authorizer.Decision(func() ast.Ref { return ast.MustParseRef("data.system.authz.allow") }))
	recAllow := httptest.NewRecorder()
	hAllow.ServeHTTP(recAllow, httptest.NewRequest(http.MethodGet, "/v1/data/app", nil))
	if recAllow.Code != http.StatusOK {
		t.Fatalf("POSITIVE_CONTROL_FAILED: explicit allow := true expected 200, got %d", recAllow.Code)
	}

	// Witness: undefined/empty rule body MUST fail closed (non-200; specifically HTTP 500)
	modUndef := ast.MustParseModuleWithOpts("package system.authz\nimport rego.v1\nallow if { input.identity == \"never\" }\n", ast.ParserOptions{RegoVersion: ast.RegoV1})
	cUndef := ast.NewCompiler()
	cUndef.Compile(map[string]*ast.Module{"undef.rego": modUndef})
	hUndef := authorizer.NewBasic(inner, func() *ast.Compiler { return cUndef }, inmem.New(),
		authorizer.Decision(func() ast.Ref { return ast.MustParseRef("data.system.authz.allow") }))
	recUndef := httptest.NewRecorder()
	hUndef.ServeHTTP(recUndef, httptest.NewRequest(http.MethodGet, "/v1/data/app", nil))
	if recUndef.Code != http.StatusInternalServerError {
		t.Fatalf("WITNESS_M1_AUTHORIZER_UNDEFINED_FAIL_OPEN: empty/undefined decision returned HTTP %d (want 500 fail-closed)", recUndef.Code)
	}
}
