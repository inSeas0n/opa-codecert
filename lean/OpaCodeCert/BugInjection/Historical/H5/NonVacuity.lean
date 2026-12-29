/-
  OpaCodeCert.BugInjection.Historical.H5.NonVacuity — Clean OPA v1.23.3 rejects repeated-element
  bypass while accepting genuinely complete approvals.
-/

import OpaCodeCert.BugInjection.Historical.H5.Witness
import OpaCodeCert.Proofs.EvaluatorProofs

namespace OpaCodeCert.BugInjection.Historical.H5

open OpaCodeCert.Spec

theorem h5_clean_rejects_repeated_array :
    arraySetSubsetFixed h5RepeatedArray h5RequiredSet = false := rfl

theorem h5_clean_accepts_complete_array :
    arraySetSubsetFixed h5ValidArray h5RequiredSet = true := rfl

end OpaCodeCert.BugInjection.Historical.H5
