# ART poisoning / expanded V07 — feasibility assessment

This document records the outcome of the bounded feasibility review for a
lightweight ART poisoning scenario. **It is not an evidence schema, not a
measurement, and not a change to V07.** The V07 evidence contract 1.0 in
`CONTRACT.md` is unchanged.

## Requirement under review

Workstream B asked, after the V06/V04 evidence: evaluate a documented
lightweight ART poisoning scenario using **official methodology only**, and
only if bounded CPU feasibility holds; otherwise document "not implemented".
V07 must not change without an official method and a valid, compatible
gradient-based estimator.

## What was checked

Against the pinned `adversarial-robustness-toolbox==1.20.1` (no PyTorch, no
TensorFlow), using the standard library and the installed package metadata only
— no weights, no training, no deployed model:

| Item | Finding |
| --- | --- |
| ART poisoning attacks shipped in 1.20.1 | `BackdoorAttack*`, `FeatureCollisionAttack`, `GradientMatchingAttack`, `BullseyePolytopeAttackPyTorch`, `PoisoningAttackBackdoor`, `PoisoningAttackCleanLabelBackdoor`, `PoisoningAttackSVM`, and others |
| Estimator requirement | All attacks except `PoisoningAttackSVM` require a gradient-based neural-network classifier (PyTorch or TensorFlow backend) |
| `PoisoningAttackSVM` | Targets a SciKit **SVM** (`ScikitlearnSVC`), not the decision tree used by V07 |
| Backend availability | `torch` and `tensorflow` are **not installed**; installing them would require heavyweight wheels and weights, which the workstream forbids |
| Pinned V07 estimator | `DecisionTreeClassifier(max_depth=3, random_state=42)` — gradient-free, not a poisoning target for the official attacks |

## Conclusion: not implemented

A lightweight ART poisoning scenario is **not implemented**, for the reasons
below. No attack was executed, so there is no poisoning measurement and no
poisoning evidence in this repository.

1. **No compatible estimator.** The pinned V07 estimator is a gradient-free
   decision tree. No official ART poisoning attack targets it. The only
   non-neural attack (`PoisoningAttackSVM`) targets an SVM, which would require
   changing the estimator.
2. **Changing V07 is forbidden here.** The workstream does not permit a V07
   change without an official method and a valid, compatible gradient-based
   estimator, which the bounded CPU, no-large-weights environment cannot
   provide.
3. **Backends are absent.** Every gradient-based poisoning attack requires
   PyTorch or TensorFlow, which the environment deliberately does not include.

## What remains valid

- V07 remains the fixed Iris input-variation scenario described in
  `CONTRACT.md`; it is not expanded to poisoning.
- The V08 checksum and the V08 static-analysis provenance are unaffected.
- This workstream adds no poisoning, backdoor or extraction claim.

## References

- ART poisoning attack documentation (pinned release 1.20.1) and installed
  package metadata were inspected locally; no attack or estimator was trained or
  run.