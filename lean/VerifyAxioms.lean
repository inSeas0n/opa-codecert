/-
  VerifyAxioms.lean — Exhaustive Pure-Init #guard_msgs Axiom Audit Across 100% of Public Project Theorems.
-/

import OpaCodeCert

/-- info: 'OpaCodeCert.Proofs.h1_reduceFixed_internedEmpty_always_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h1_reduceFixed_internedEmpty_always_empty
/-- info: 'OpaCodeCert.Proofs.h1_reduceFixed_isolates_shared_and_bob' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h1_reduceFixed_isolates_shared_and_bob
/-- info: 'OpaCodeCert.Proofs.h1_gate_query_always_allow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h1_gate_query_always_allow
/-- info: 'OpaCodeCert.Proofs.h1_alice_elevated_when_triggered' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h1_alice_elevated_when_triggered
/-- info: 'OpaCodeCert.Proofs.h1_bob_never_elevated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h1_bob_never_elevated
/-- info: 'OpaCodeCert.Proofs.h5_arraySetSubsetFixed_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h5_arraySetSubsetFixed_sound
/-- info: 'OpaCodeCert.Proofs.h5_arraySetSubsetFixed_complete' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h5_arraySetSubsetFixed_complete
/-- info: 'OpaCodeCert.Proofs.h5_arraySetSubsetFixed_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h5_arraySetSubsetFixed_satisfies_spec
/-- info: 'OpaCodeCert.Proofs.h5_empty_set_subset_of_empty_array' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h5_empty_set_subset_of_empty_array
/-- info: 'OpaCodeCert.Proofs.h5_repeated_element_cannot_cover_missing' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h5_repeated_element_cannot_cover_missing
/-- info: 'OpaCodeCert.Proofs.h6_globIndexerEvalFixed_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h6_globIndexerEvalFixed_sound
/-- info: 'OpaCodeCert.Proofs.h6_backslash_before_delim_splits_two_segments' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h6_backslash_before_delim_splits_two_segments
/-- info: 'OpaCodeCert.Proofs.h6_wildcard_exe_matches_backslash_dot_exe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h6_wildcard_exe_matches_backslash_dot_exe
/-- info: 'OpaCodeCert.Proofs.h7_bucketInsertFixed_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h7_bucketInsertFixed_satisfies_spec
/-- info: 'OpaCodeCert.Proofs.h7_bucketInsertFixed_finds_inserted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h7_bucketInsertFixed_finds_inserted
/-- info: 'OpaCodeCert.Proofs.h7_commutative_array_hash_collision' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h7_commutative_array_hash_collision
/-- info: 'OpaCodeCert.Proofs.h7_decoy_target_decoy_lookup_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h7_decoy_target_decoy_lookup_preserved
/-- info: 'OpaCodeCert.Proofs.h2_optimizedEvalFixed_eq_authored' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h2_optimizedEvalFixed_eq_authored
/-- info: 'OpaCodeCert.Proofs.h2_optimizedEvalFixed_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h2_optimizedEvalFixed_satisfies_spec
/-- info: 'OpaCodeCert.Proofs.h2_missing_role_rejected_for_bound_negation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h2_missing_role_rejected_for_bound_negation
/-- info: 'OpaCodeCert.Proofs.h2_admin_role_accepted_for_bound_negation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h2_admin_role_accepted_for_bound_negation
/-- info: 'OpaCodeCert.Proofs.h2_banned_role_rejected_all_variants' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h2_banned_role_rejected_all_variants
/-- info: 'OpaCodeCert.Proofs.h3_allocSupportName_skips_singleton' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h3_allocSupportName_skips_singleton
/-- info: 'OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_ids_disjoint' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_ids_disjoint
/-- info: 'OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_preserves_unoptimized' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_preserves_unoptimized
/-- info: 'OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_satisfies_spec
/-- info: 'OpaCodeCert.Proofs.h3_disabled_user_get_denied_on_allow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h3_disabled_user_get_denied_on_allow
/-- info: 'OpaCodeCert.Proofs.h4_default_protects_all_system_paths' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h4_default_protects_all_system_paths
/-- info: 'OpaCodeCert.Proofs.h4_default_allows_all_app_paths' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h4_default_allows_all_app_paths
/-- info: 'OpaCodeCert.Proofs.h4_policyApiAllowFixed_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h4_policyApiAllowFixed_satisfies_spec
/-- info: 'OpaCodeCert.Proofs.h4_tie_goes_to_protected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h4_tie_goes_to_protected
/-- info: 'OpaCodeCert.Proofs.h4_carveout_system_log_leaves_system_authz_protected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h4_carveout_system_log_leaves_system_authz_protected
/-- info: 'OpaCodeCert.Proofs.h4_longer_protected_overrides_carveout' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h4_longer_protected_overrides_carveout
/-- info: 'OpaCodeCert.Proofs.h4_segment_boundary_systemx_not_protected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.h4_segment_boundary_systemx_not_protected
/-- info: 'OpaCodeCert.Proofs.m1_authorizerDecisionFixed_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.m1_authorizerDecisionFixed_sound
/-- info: 'OpaCodeCert.Proofs.m1_authorizerDecisionFixed_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.m1_authorizerDecisionFixed_satisfies_spec
/-- info: 'OpaCodeCert.Proofs.m1_rejects_empty_and_non_bool' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.m1_rejects_empty_and_non_bool
/-- info: 'OpaCodeCert.Proofs.master_control_plane_isolation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.master_control_plane_isolation
/-- info: 'OpaCodeCert.Proofs.master_partial_eval_soundness' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.master_partial_eval_soundness
/-- info: 'OpaCodeCert.Proofs.master_evaluator_builtin_soundness' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.master_evaluator_builtin_soundness
/-- info: 'OpaCodeCert.Proofs.opa_v1233_eight_pillar_crown' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.Proofs.opa_v1233_eight_pillar_crown
/-- info: 'OpaCodeCert.BugInjection.Historical.H1.h1_clean_preserves_gate_and_bob' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H1.h1_clean_preserves_gate_and_bob
/-- info: 'OpaCodeCert.BugInjection.Historical.H1.h1_clean_elevates_alice_only' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H1.h1_clean_elevates_alice_only
/-- info: 'OpaCodeCert.BugInjection.Historical.H1.h1_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H1.h1_reverted_violates_spec
/-- info: 'OpaCodeCert.BugInjection.Historical.H1.h1_reverted_leaks_within_policy_literal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H1.h1_reverted_leaks_within_policy_literal
/-- info: 'OpaCodeCert.BugInjection.Historical.H2.h2_clean_rejects_missing_role' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H2.h2_clean_rejects_missing_role
/-- info: 'OpaCodeCert.BugInjection.Historical.H2.h2_clean_accepts_admin_role' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H2.h2_clean_accepts_admin_role
/-- info: 'OpaCodeCert.BugInjection.Historical.H2.h2_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H2.h2_reverted_violates_spec
/-- info: 'OpaCodeCert.BugInjection.Historical.H3.h3_clean_denies_disabled_user' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H3.h3_clean_denies_disabled_user
/-- info: 'OpaCodeCert.BugInjection.Historical.H3.h3_clean_allows_active_user' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H3.h3_clean_allows_active_user
/-- info: 'OpaCodeCert.BugInjection.Historical.H3.h3_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H3.h3_reverted_violates_spec
/-- info: 'OpaCodeCert.BugInjection.Historical.H4.h4_clean_rejects_system_authz_and_log' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H4.h4_clean_rejects_system_authz_and_log
/-- info: 'OpaCodeCert.BugInjection.Historical.H4.h4_clean_allows_app_package' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H4.h4_clean_allows_app_package
/-- info: 'OpaCodeCert.BugInjection.Historical.H4.h4_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H4.h4_reverted_violates_spec
/-- info: 'OpaCodeCert.BugInjection.Historical.H5.h5_clean_rejects_repeated_array' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H5.h5_clean_rejects_repeated_array
/-- info: 'OpaCodeCert.BugInjection.Historical.H5.h5_clean_accepts_complete_array' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H5.h5_clean_accepts_complete_array
/-- info: 'OpaCodeCert.BugInjection.Historical.H5.h5_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H5.h5_reverted_violates_spec
/-- info: 'OpaCodeCert.BugInjection.Historical.H6.h6_clean_denies_backslash_filename' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H6.h6_clean_denies_backslash_filename
/-- info: 'OpaCodeCert.BugInjection.Historical.H6.h6_clean_denies_plain_filename' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H6.h6_clean_denies_plain_filename
/-- info: 'OpaCodeCert.BugInjection.Historical.H6.h6_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H6.h6_reverted_violates_spec
/-- info: 'OpaCodeCert.BugInjection.Historical.H7.h7_clean_preserves_target_after_repeat' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H7.h7_clean_preserves_target_after_repeat
/-- info: 'OpaCodeCert.BugInjection.Historical.H7.h7_clean_preserves_decoy_after_repeat' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H7.h7_clean_preserves_decoy_after_repeat
/-- info: 'OpaCodeCert.BugInjection.Historical.H7.h7_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Historical.H7.h7_reverted_violates_spec
/-- info: 'OpaCodeCert.BugInjection.Mutants.M1.m1_clean_rejects_empty_undefined' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Mutants.M1.m1_clean_rejects_empty_undefined
/-- info: 'OpaCodeCert.BugInjection.Mutants.M1.m1_clean_allows_explicit_true' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Mutants.M1.m1_clean_allows_explicit_true
/-- info: 'OpaCodeCert.BugInjection.Mutants.M1.m1_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms OpaCodeCert.BugInjection.Mutants.M1.m1_mutated_violates_spec
