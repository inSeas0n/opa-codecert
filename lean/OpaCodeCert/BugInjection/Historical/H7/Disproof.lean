/-
  OpaCodeCert.BugInjection.Historical.H7.Disproof — Machine-checked disproof that reverted
  `object.insert` (`obj.elems[hash] = curr`) violates Tier-1 H7BucketCollisionSafe.
-/

import OpaCodeCert.BugInjection.Historical.H7.Witness
import OpaCodeCert.BugInjection.Historical.H7.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Historical.H7

open OpaCodeCert.Spec

theorem h7_reverted_violates_spec :
    bucketLookup h7TargetKey (bucketInsertReverted h7PreOverwriteBucket h7DecoyKey true) = none ∧
    bucketLookup h7TargetKey h7PreOverwriteBucket = some true ∧
    ¬ H7BucketCollisionSafe bucketInsertReverted := by
  refine ⟨rfl, rfl, ?_⟩
  intro hspec
  have h : (none : Option Bool) = some true :=
    hspec h7PreOverwriteBucket h7TargetKey h7DecoyKey true rfl
  cases h

end OpaCodeCert.BugInjection.Historical.H7
