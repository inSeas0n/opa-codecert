/-
  OpaCodeCert.BugInjection.Historical.H7.NonVacuity — Clean OPA v1.23.3 preserves target
  `["db", "delete"]` lookup after decoy `["delete", "db"]` repeats.
-/

import OpaCodeCert.BugInjection.Historical.H7.Witness
import OpaCodeCert.Proofs.EvaluatorProofs

namespace OpaCodeCert.BugInjection.Historical.H7

open OpaCodeCert.Spec

theorem h7_clean_preserves_target_after_repeat :
    bucketLookup h7TargetKey (bucketInsertFixed h7PreOverwriteBucket h7DecoyKey true) = some true := rfl

theorem h7_clean_preserves_decoy_after_repeat :
    bucketLookup h7DecoyKey (bucketInsertFixed h7PreOverwriteBucket h7DecoyKey true) = some true := rfl

end OpaCodeCert.BugInjection.Historical.H7
