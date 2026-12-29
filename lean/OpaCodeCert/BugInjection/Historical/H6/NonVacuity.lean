/-
  OpaCodeCert.BugInjection.Historical.H6.NonVacuity — Clean OPA v1.23.3 denies both
  `"setup.exe"` and `"setup\\.exe"` under indexed `glob.match("*.exe", [], input.filename)`.
-/

import OpaCodeCert.BugInjection.Historical.H6.Witness
import OpaCodeCert.Proofs.EvaluatorProofs

namespace OpaCodeCert.BugInjection.Historical.H6

open OpaCodeCert.Spec

theorem h6_clean_denies_backslash_filename :
    globIndexerEvalFixed 46 h6PatternExe h6BackslashFilename = true ∧
    globMatchGround 46 h6PatternExe h6BackslashFilename = true :=
  ⟨rfl, rfl⟩

theorem h6_clean_denies_plain_filename :
    globIndexerEvalFixed 46 h6PatternExe h6PlainFilename = true := rfl

end OpaCodeCert.BugInjection.Historical.H6
