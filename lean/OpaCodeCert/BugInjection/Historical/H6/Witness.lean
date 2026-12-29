/-
  OpaCodeCert.BugInjection.Historical.H6.Witness — GHSA-5g9p-48c5-fv9h.
  Pre-v1.23.3 `v1/ast/index.go:splitStringEscaped` treated backslashes in matched values as
  escapes, merging segments on `"setup\\.exe"` so the rule index skipped `glob.match("*.exe", [], ...)`.
-/

import OpaCodeCert.Spec.EvaluatorSpec

namespace OpaCodeCert.BugInjection.Historical.H6

open OpaCodeCert.Spec

/-- Reverted pre-v1.23.3 `splitStringEscaped`: treats ASCII 92 (`\`) as escaping the next byte. -/
def splitEscapedAux (delim : Nat) (escaped : Bool) (cur : List Nat) : List Nat → List (List Nat)
  | [] => [cur.reverse]
  | b :: bs =>
    if escaped then
      splitEscapedAux delim false (b :: cur) bs
    else if Nat.beq b 92 then
      splitEscapedAux delim true (b :: cur) bs
    else if Nat.beq b delim then
      cur.reverse :: splitEscapedAux delim false [] bs
    else
      splitEscapedAux delim false (b :: cur) bs

def splitEscapedReverted (delim : Nat) (s : List Nat) : List (List Nat) :=
  splitEscapedAux delim false [] s

/-- Reverted pre-v1.23.3 indexed rule evaluation using `splitEscapedReverted` on values. -/
def globIndexerEvalReverted (delim : Nat) (pat val : List Nat) : Bool :=
  let patSegs := splitEscapedReverted delim pat
  let valSegs := splitEscapedReverted delim val
  if Nat.beq patSegs.length valSegs.length then
    globSegsMatch patSegs valSegs
  else
    false

/-- Pattern `"*.exe"` (`[42, 46, 101, 120, 101]`). -/
def h6PatternExe : List Nat := [42, 46, 101, 120, 101]

/-- Crafted value `"setup\\.exe"` (`[115, 101, 116, 117, 112, 92, 46, 101, 120, 101]`). -/
def h6BackslashFilename : List Nat := [115, 101, 116, 117, 112, 92, 46, 101, 120, 101]

/-- Plain value `"setup.exe"`. -/
def h6PlainFilename : List Nat := [115, 101, 116, 117, 112, 46, 101, 120, 101]

end OpaCodeCert.BugInjection.Historical.H6
