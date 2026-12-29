/-
  OpaCodeCert.Spec.EvaluatorSpec
  Tier-2 executable models for OPA v1.23.3 evaluator and AST data structures:
    - H1 (GHSA-3286-9922-cjp3): Interned empty set & shared literal copy-on-write
    - H5 (GHSA-j899-53v3-qr3r): object.subset(array, set) distinct element matching
    - H6 (GHSA-5g9p-48c5-fv9h): glob.match rule indexer non-escaping delimiter split
    - H7 (GHSA-3vxw-p2w9-mgrj): object comprehension colliding hash-bucket chain update
-/

namespace OpaCodeCert.Spec

/-! ## Common structural helpers (0 Classical.choice, 0 Quot.sound, 0 partial) -/

def natElemMem (x : Nat) : List Nat → Bool
  | [] => false
  | y :: ys => if Nat.beq x y then true else natElemMem x ys

def natListEq : List Nat → List Nat → Bool
  | [], [] => true
  | [], _ :: _ => false
  | _ :: _, [] => false
  | x :: xs, y :: ys => if Nat.beq x y then natListEq xs ys else false

def natDedupAcc (acc : List Nat) : List Nat → List Nat
  | [] => acc
  | x :: xs =>
    if natElemMem x acc then natDedupAcc acc xs
    else natDedupAcc (x :: acc) xs

def natDedup (xs : List Nat) : List Nat :=
  natDedupAcc [] xs

/-! ## H1 (GHSA-3286-9922-cjp3): Set Ownership & Copy-on-Write Model -/

/-- State of three set slots during virtual-partial rule reduction:
    `internedEmpty` = process-wide singleton returned by disjoint set ops (`&`, `-`)
    `sharedLiteral` = compiled rule-head set literal (e.g., `{"viewer"}`)
    `aliceOwned`    = Alice's resulting set after optional `contains "admin"`
    `bobObserved`   = Bob's resulting set (must stay isolated from Alice's elevation) -/
structure H1EvalState where
  internedEmpty : List Nat
  sharedLiteral : List Nat
  aliceSet : List Nat
  bobSet : List Nat

/-- Source of single-value rule set:
    0 = disjoint intersection (`{"x"} & {"y"}`) -> points to interned empty set
    1 = compiled literal (`{"viewer"}`, elem 1) -> points to shared literal
    2 = fresh set comprehension (`{"viewer"}`) -> already freshly allocated -/
def h1InitState (ruleShape : Nat) : H1EvalState :=
  match ruleShape with
  | 0 => { internedEmpty := [], sharedLiteral := [1], aliceSet := [], bobSet := [] }
  | 1 => { internedEmpty := [], sharedLiteral := [1], aliceSet := [1], bobSet := [1] }
  | _ => { internedEmpty := [], sharedLiteral := [1], aliceSet := [1], bobSet := [1] }

/-- Fixed OPA v1.23.3 copy-on-write reduction (`evalVirtualPartial.reduce` + `set.Add` guard):
    when `contains` fires with element `elevElem` (e.g., 99 = "admin"), an unowned set is copied
    first so neither `internedEmpty` nor `sharedLiteral` nor `bobSet` is mutated. -/
def h1ReduceFixed (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat) : H1EvalState :=
  let st := h1InitState ruleShape
  if triggerContains then
    let newAlice := if natElemMem elevElem st.aliceSet then st.aliceSet else elevElem :: st.aliceSet
    { internedEmpty := st.internedEmpty
      sharedLiteral := st.sharedLiteral
      aliceSet := newAlice
      bobSet := st.bobSet }
  else
    st

/-- Evaluate concrete H1 policy query against post-reduction state:
    queryTarget = 0: unrelated `gate.decision == "allow"` (`!(99 ∈ internedEmpty)`)
    queryTarget = 1: `alice` has elevated role `elevElem`
    queryTarget = 2: `bob` has elevated role `elevElem` (must stay false when distinct)
    queryTarget = 3: `bob` has base role `1` ("viewer") -/
def h1QueryFixed (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat) (queryTarget : Nat) : Bool :=
  let st := h1ReduceFixed ruleShape triggerContains elevElem
  match queryTarget with
  | 0 => !(natElemMem elevElem st.internedEmpty)
  | 1 => natElemMem elevElem st.aliceSet
  | 2 => natElemMem elevElem st.bobSet
  | _ => natElemMem 1 st.bobSet

/-! ## H5 (GHSA-j899-53v3-qr3r): `object.subset(array, set)` Distinct Matching -/

/-- Fixed OPA v1.23.3 `arraySetSubset` semantics:
    collects distinct matched elements from `super` that belong to `sub`, returning `true`
    iff every element of `sub` appears in `super` (and empty `sub` is always a subset). -/
def arraySetSubsetFixed (super : List Nat) : List Nat → Bool
  | [] => true
  | req :: rest =>
    if natElemMem req super then arraySetSubsetFixed super rest
    else false

/-! ## H6 (GHSA-5g9p-48c5-fv9h): `glob.match` Rule Indexer Unescaped Splitting -/

/-- Split a byte list on `delim` treating backslash (92) as an ordinary character,
    matching OPA v1.23.3 `v1/ast/index.go:splitString`. -/
def splitUnescapedAux (delim : Nat) (cur : List Nat) : List Nat → List (List Nat)
  | [] => [cur.reverse]
  | b :: bs =>
    if Nat.beq b delim then cur.reverse :: splitUnescapedAux delim [] bs
    else splitUnescapedAux delim (b :: cur) bs

def splitUnescaped (delim : Nat) (s : List Nat) : List (List Nat) :=
  splitUnescapedAux delim [] s

/-- Check whether pattern contains backslash (ASCII 92). -/
def hasBackslash (s : List Nat) : Bool :=
  natElemMem 92 s

/-- Wildcard segment `[42]` (`"*"`) matches any single segment; literal matches exact bytes. -/
def globSegMatch (patSeg valSeg : List Nat) : Bool :=
  if natListEq patSeg [42] then true
  else natListEq patSeg valSeg

def globSegsMatch : List (List Nat) → List (List Nat) → Bool
  | [], [] => true
  | [], _ :: _ => false
  | _ :: _, [] => false
  | p :: ps, v :: vs => if globSegMatch p v then globSegsMatch ps vs else false

/-- Ground-truth unindexed `glob.match` semantics over delimiter-segmented patterns. -/
def globMatchGround (delim : Nat) (pat val : List Nat) : Bool :=
  globSegsMatch (splitUnescaped delim pat) (splitUnescaped delim val)

/-- Fixed OPA v1.23.3 indexed rule evaluation:
    patterns with `\` bypass indexing (falling back to ground match); otherwise the indexer
    splits both pattern and value via `splitUnescaped` (no backslash escaping). -/
def globIndexerEvalFixed (delim : Nat) (pat val : List Nat) : Bool :=
  if hasBackslash pat then
    globMatchGround delim pat val
  else
    let patSegs := splitUnescaped delim pat
    let valSegs := splitUnescaped delim val
    if Nat.beq patSegs.length valSegs.length then
      globSegsMatch patSegs valSegs
    else
      false

/-! ## H7 (GHSA-3vxw-p2w9-mgrj): Object Comprehension Hash-Bucket Chain Update -/

/-- Pair key `(k0, k1)` modeling 2-element Rego array keys `[resource, action]`. -/
structure PairKey where
  k0 : Nat
  k1 : Nat

def pairKeyEq (a b : PairKey) : Bool :=
  Nat.beq a.k0 b.k0 && Nat.beq a.k1 b.k1

/-- Commutative sum hash mirroring OPA `Array.Hash()`, where `(a, b)` and `(b, a)` collide. -/
def pairKeyHash (k : PairKey) : Nat :=
  k.k0 + k.k1

/-- One entry inside an object hash bucket chain. -/
structure BucketNode where
  key : PairKey
  val : Bool

/-- Lookup key `k` in a hash-bucket chain (only scanning entries with matching key). -/
def bucketLookup (k : PairKey) : List BucketNode → Option Bool
  | [] => none
  | nd :: rest =>
    if pairKeyEq nd.key k then some nd.val
    else bucketLookup k rest

/-- Replace value of an existing key in place without dropping colliding siblings ahead of it. -/
def bucketUpdateInPlace (k : PairKey) (v : Bool) : List BucketNode → List BucketNode
  | [] => []
  | nd :: rest =>
    if pairKeyEq nd.key k then { key := nd.key, val := v } :: rest
    else nd :: bucketUpdateInPlace k v rest

/-- Check if key `k` already exists in bucket chain. -/
def bucketHasKey (k : PairKey) : List BucketNode → Bool
  | [] => false
  | nd :: rest => if pairKeyEq nd.key k then true else bucketHasKey k rest

/-- Fixed OPA v1.23.3 `object.insert` for a single hash bucket:
    if `k` is present, update its value in place preserving the entire chain;
    otherwise prepend `{key := k, val := v}` to the bucket head. -/
def bucketInsertFixed (b : List BucketNode) (k : PairKey) (v : Bool) : List BucketNode :=
  if bucketHasKey k b then
    bucketUpdateInPlace k v b
  else
    { key := k, val := v } :: b

/-- Build object comprehension bucket by sequentially inserting `(key, val)` pairs. -/
def buildBucketFixed (items : List BucketNode) : List BucketNode :=
  items.foldl (fun acc nd => bucketInsertFixed acc nd.key nd.val) []

/-- Query whether `qKey` maps to `true` after building the object comprehension. -/
def objCompLookupFixed (items : List BucketNode) (qKey : PairKey) : Bool :=
  match bucketLookup qKey (buildBucketFixed items) with
  | some true => true
  | some false => false
  | none => false

end OpaCodeCert.Spec
