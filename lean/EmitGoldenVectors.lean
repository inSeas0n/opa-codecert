/-
  EmitGoldenVectors.lean — Deterministic Pure-Init Lean 4.37.0 Golden Vector Emitter.
  Emits 160 structurally unique accept+reject vectors (20 per suite across H1..H7 + M1)
  evaluated directly by the verified Tier-2 Lean models. Single trailing LF via IO.print.
  0 partial, 0 unsafe, 0 @[extern], 0 @[implemented_by] (Kernel #7 QED_LEAF clean).
-/

import OpaCodeCert

open OpaCodeCert.Spec

namespace OpaEmit

structure GoldenRow where
  id : String
  cve : String
  leanAccept : Bool
  paramsJson : String

def bStr (b : Bool) : String :=
  if b then "true" else "false"

def bBit (b : Bool) : String :=
  if b then "1" else "0"

def natListJson (xs : List Nat) : String :=
  "[" ++ String.intercalate "," (xs.map toString) ++ "]"

def pairListJson (xs : List (Nat × Nat)) : String :=
  "[" ++ String.intercalate "," (xs.map (fun p => "[" ++ toString p.1 ++ "," ++ toString p.2 ++ "]")) ++ "]"

def pad2 (n : Nat) : String :=
  if n < 10 then "0" ++ toString n else toString n

/-! ## Suite H1 (20 unique vectors) -/

def h1Cases : List (Nat × Bool × Nat × Nat) :=
  [ (0, true, 99, 0),  (0, false, 99, 0), (0, true, 77, 0),  (0, true, 88, 0),
    (1, true, 99, 0),  (1, false, 99, 0), (2, true, 99, 0),  (0, true, 99, 1),
    (1, true, 99, 1),  (2, true, 77, 1),  (0, false, 99, 1), (1, false, 99, 1),
    (0, true, 99, 2),  (0, false, 99, 2), (1, true, 99, 2),  (1, true, 77, 2),
    (2, true, 88, 2),  (0, true, 99, 3),  (1, true, 99, 3),  (1, false, 77, 3) ]

def buildH1Rows : List GoldenRow :=
  (h1Cases.zipIdx 1).map fun (c, idx) =>
    let (rs, tc, ee, qt) := c
    let acc := h1QueryFixed rs tc ee qt
    { id := "H1-" ++ pad2 idx
      cve := "H1"
      leanAccept := acc
      paramsJson :=
        "{\"rule_shape\":" ++ toString rs ++
        ",\"trigger_contains\":" ++ bStr tc ++
        ",\"elev_elem\":" ++ toString ee ++
        ",\"query_target\":" ++ toString qt ++ "}" }

/-! ## Suite H2 (20 unique vectors: 5 variants x 4 roles) -/

def h2Cases : List (Nat × Nat) :=
  [ (0, 0), (0, 1), (0, 2), (0, 3),
    (1, 0), (1, 1), (1, 2), (1, 3),
    (2, 0), (2, 1), (2, 2), (2, 3),
    (3, 0), (3, 1), (3, 2), (3, 3),
    (4, 0), (4, 1), (4, 2), (4, 3) ]

def buildH2Rows : List GoldenRow :=
  (h2Cases.zipIdx 1).map fun (c, idx) =>
    let (v, r) := c
    let acc := h2OptimizedEvalFixed v r
    { id := "H2-" ++ pad2 idx
      cve := "H2"
      leanAccept := acc
      paramsJson := "{\"variant\":" ++ toString v ++ ",\"role_val\":" ++ toString r ++ "}" }

/-! ## Suite H3 (20 unique vectors across 2 entrypoints) -/

def h3Cases : List (Nat × Bool × Bool × Bool × Bool × Bool) :=
  [ (0, true,  false, false, false, false),
    (0, false, true,  false, false, false),
    (0, false, false, true,  false, false),
    (0, true,  true,  false, false, false),
    (0, true,  false, false, true,  false),
    (0, false, false, false, false, false),
    (0, false, false, false, true,  false),
    (0, false, false, false, false, true),
    (0, false, false, false, true,  true),
    (0, false, true,  true,  true,  true),
    (1, false, false, false, true,  false),
    (1, false, false, false, false, true),
    (1, false, false, false, true,  true),
    (1, true,  false, false, true,  false),
    (1, false, true,  false, false, true),
    (1, false, false, false, false, false),
    (1, true,  false, false, false, false),
    (1, false, true,  false, false, false),
    (1, false, false, true,  false, false),
    (1, true,  true,  true,  false, false) ]

def buildH3Rows : List GoldenRow :=
  let comp := compileTwoEntrypointsFixed 102
  (h3Cases.zipIdx 1).map fun (c, idx) =>
    let (ep, d, l, b, m, p) := c
    let acc := evalCompiledEntrypoint comp ep d l b m p
    { id := "H3-" ++ pad2 idx
      cve := "H3"
      leanAccept := acc
      paramsJson :=
        "{\"ep\":" ++ toString ep ++
        ",\"disabled\":" ++ bStr d ++
        ",\"locked\":" ++ bStr l ++
        ",\"banned\":" ++ bStr b ++
        ",\"method_delete\":" ++ bStr m ++
        ",\"path_admin\":" ++ bStr p ++ "}" }

/-! ## Suite H4 (20 unique vectors across 6 server.apis.policy configs) -/

def h4ConfigProt (cfgId : Nat) : List (List Nat) :=
  match cfgId with
  | 0 => [[1]]
  | 1 => [[1]]
  | 2 => [[1]]
  | 3 => [[1], [2]]
  | 4 => [[1, 2, 6]]
  | _ => []

def h4ConfigAllow (cfgId : Nat) : List (List Nat) :=
  match cfgId with
  | 0 => []
  | 1 => [[1, 3]]
  | 2 => [[1]]
  | 3 => []
  | 4 => [[1, 2]]
  | _ => []

def h4Cases : List (Nat × List Nat) :=
  [ (0, [1, 2]),        (0, [1, 3]),        (0, [1, 4]),        (0, [1]),
    (0, [1, 2, 6]),     (0, [5, 6]),        (0, [5, 2]),        (0, [9, 6]),
    (1, [1, 3, 8]),     (1, [1, 3]),        (1, [1, 2]),        (1, [1, 4]),
    (2, [1, 2]),        (2, [5, 6]),        (3, [2, 6]),        (3, [5, 7]),
    (4, [1, 2, 6]),     (4, [1, 2, 6, 7]),  (4, [1, 2, 7]),     (5, [1, 2]) ]

def buildH4Rows : List GoldenRow :=
  (h4Cases.zipIdx 1).map fun (c, idx) =>
    let (cid, pth) := c
    let acc := policyApiAllowFixed (h4ConfigProt cid) (h4ConfigAllow cid) pth
    { id := "H4-" ++ pad2 idx
      cve := "H4"
      leanAccept := acc
      paramsJson := "{\"cfg_id\":" ++ toString cid ++ ",\"path\":" ++ natListJson pth ++ "}" }

/-! ## Suite H5 (20 unique vectors for object.subset(array, set)) -/

def h5Cases : List (List Nat × List Nat) :=
  [ ([1, 1], [1, 2]),
    ([1, 1, 1], [1, 2, 3]),
    ([1, 2, 2], [1, 2, 3]),
    ([2, 2], [1, 2]),
    ([1], [1, 2]),
    ([], [1]),
    ([3, 3, 4], [1, 2]),
    ([1, 3, 3], [1, 2, 3]),
    ([4, 4, 4, 4], [1, 2, 3, 4]),
    ([5, 5], [1, 5]),
    ([], []),
    ([1], []),
    ([1, 2], [1, 2]),
    ([2, 1], [1, 2]),
    ([1, 1, 2], [1, 2]),
    ([1, 2, 3], [1, 2]),
    ([3, 2, 1], [1, 2, 3]),
    ([1, 2, 3, 4], [2, 4]),
    ([5, 1, 5, 2], [1, 2, 5]),
    ([1, 2, 3, 4, 5], [1, 3, 5]) ]

def buildH5Rows : List GoldenRow :=
  (h5Cases.zipIdx 1).map fun (c, idx) =>
    let (sup, sub) := c
    let acc := arraySetSubsetFixed sup sub
    { id := "H5-" ++ pad2 idx
      cve := "H5"
      leanAccept := acc
      paramsJson := "{\"super\":" ++ natListJson sup ++ ",\"sub\":" ++ natListJson sub ++ "}" }

/-! ## Suite H6 (20 unique vectors for glob.match rule indexing) -/

def strBytes (s : String) : List Nat :=
  s.toList.map (fun c => c.toNat)

def h6Cases : List (Nat × String × String) :=
  [ (46, "*.exe", "setup\\.exe"),
    (46, "*.exe", "setup.exe"),
    (46, "*.exe", "a\\.exe"),
    (46, "*.exe", "foo\\\\.exe"),
    (46, "*.*.exe", "a\\.b\\.exe"),
    (46, "*.*.exe", "a.b.exe"),
    (46, "*.dll", "lib\\.dll"),
    (47, "*/run.sh", "bin\\/run.sh"),
    (47, "*/run.sh", "bin/run.sh"),
    (47, "app/*", "app/\\admin"),
    (46, "*.exe", "setup.txt"),
    (46, "*.exe", "setup\\.txt"),
    (46, "*.exe", "noext"),
    (46, "*.exe", "a.b.exe"),
    (46, "*.exe", "a\\.b.exe"),
    (46, "*.dll", "setup\\.exe"),
    (47, "*/run.sh", "run.sh"),
    (47, "*/run.sh", "a/b/run.sh"),
    (47, "app/*", "other/admin"),
    (46, "app.cfg", "app\\.cfg") ]

def buildH6Rows : List GoldenRow :=
  (h6Cases.zipIdx 1).map fun (c, idx) =>
    let (delim, pat, val) := c
    let patB := strBytes pat
    let valB := strBytes val
    let acc := globIndexerEvalFixed delim patB valB
    { id := "H6-" ++ pad2 idx
      cve := "H6"
      leanAccept := acc
      paramsJson :=
        "{\"delim\":" ++ toString delim ++
        ",\"pat\":" ++ natListJson patB ++
        ",\"val\":" ++ natListJson valB ++ "}" }

/-! ## Suite H7 (20 unique vectors for object comprehension colliding bucket keys) -/

def h7Cases : List (List (Nat × Nat) × (Nat × Nat)) :=
  [ ([(2, 1), (1, 2), (2, 1)], (1, 2)),
    ([(2, 1), (1, 2), (2, 1)], (2, 1)),
    ([(1, 2), (2, 1), (1, 2)], (2, 1)),
    ([(1, 2), (2, 1), (1, 2)], (1, 2)),
    ([(3, 4), (4, 3), (3, 4)], (4, 3)),
    ([(2, 3), (1, 4), (2, 3)], (1, 4)),
    ([(1, 4), (2, 3), (4, 1), (1, 4)], (2, 3)),
    ([(1, 4), (2, 3), (4, 1), (1, 4)], (4, 1)),
    ([(1, 2)], (1, 2)),
    ([(5, 6), (6, 5), (5, 6), (1, 2)], (6, 5)),
    ([(2, 1), (2, 1)], (1, 2)),
    ([(2, 1), (1, 2), (2, 1)], (3, 4)),
    ([(3, 4), (4, 3), (3, 4)], (1, 2)),
    ([], (1, 2)),
    ([(1, 3), (3, 1), (1, 3)], (2, 2)),
    ([(2, 3), (3, 2), (2, 3)], (1, 4)),
    ([(4, 5), (5, 4), (4, 5)], (4, 6)),
    ([(1, 2), (1, 2)], (2, 1)),
    ([(5, 6), (6, 5), (5, 6)], (2, 1)),
    ([(2, 1), (3, 4), (2, 1)], (4, 3)) ]

def buildH7Rows : List GoldenRow :=
  (h7Cases.zipIdx 1).map fun (c, idx) =>
    let (items, qk) := c
    let nodes := items.map (fun p => ({ key := { k0 := p.1, k1 := p.2 }, val := true } : BucketNode))
    let acc := objCompLookupFixed nodes { k0 := qk.1, k1 := qk.2 }
    { id := "H7-" ++ pad2 idx
      cve := "H7"
      leanAccept := acc
      paramsJson :=
        "{\"items\":" ++ pairListJson items ++
        ",\"query\":[" ++ toString qk.1 ++ "," ++ toString qk.2 ++ "]}" }

/-! ## Suite M1 (20 unique vectors for Basic Authorizer fail-closed default-deny) -/

def m1Cases : List (Nat × Nat) :=
  [ (0, 0), (0, 1), (0, 2), (0, 3),
    (1, 0), (1, 1), (1, 2), (1, 3),
    (2, 0), (2, 1), (2, 2),
    (3, 0), (3, 1), (3, 2), (3, 3),
    (4, 0), (4, 1),
    (5, 0),
    (6, 0), (6, 1) ]

def buildM1Rows : List GoldenRow :=
  (m1Cases.zipIdx 1).map fun (c, idx) =>
    let (oc, pv) := c
    let acc := authorizerDecisionFixed (authzOutcomeOfNat oc)
    { id := "M1-" ++ pad2 idx
      cve := "M1"
      leanAccept := acc
      paramsJson := "{\"outcome_code\":" ++ toString oc ++ ",\"policy_variant\":" ++ toString pv ++ "}" }

def allRows : List GoldenRow :=
  buildH1Rows ++ buildH2Rows ++ buildH3Rows ++ buildH4Rows ++
  buildH5Rows ++ buildH6Rows ++ buildH7Rows ++ buildM1Rows

def renderRow (r : GoldenRow) : String :=
  "    {\"id\":\"" ++ r.id ++
  "\",\"cve\":\"" ++ r.cve ++
  "\",\"lean_accept\":" ++ bStr r.leanAccept ++
  ",\"expected_accept\":" ++ bStr r.leanAccept ++
  ",\"lean_bit\":" ++ bBit r.leanAccept ++
  ",\"params\":" ++ r.paramsJson ++ "}"

def renderGoldenJson : String :=
  let rows := allRows
  let total := rows.length
  let accepts := (rows.filter (fun r => r.leanAccept)).length
  let rejects := total - accepts
  "{\n" ++
  "  \"schema_version\": \"1.0.0\",\n" ++
  "  \"target\": \"open-policy-agent/opa\",\n" ++
  "  \"target_version\": \"v1.23.3\",\n" ++
  "  \"target_commit\": \"709b0ad609bf523d997db014361069a2e2ba56c2\",\n" ++
  "  \"total_vectors\": " ++ toString total ++ ",\n" ++
  "  \"accept_vectors\": " ++ toString accepts ++ ",\n" ++
  "  \"reject_vectors\": " ++ toString rejects ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" (rows.map renderRow) ++ "\n" ++
  "  ]\n" ++
  "}\n"

end OpaEmit

def main (args : List String) : IO Unit := do
  let payload := OpaEmit.renderGoldenJson
  match args with
  | ["--stdout"] => IO.print payload
  | _ => IO.print payload
