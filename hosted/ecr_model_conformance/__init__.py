"""KI-11 phase 0: hosted ECR model-conformance (no AWS).

A portable harness that turns every behaviour (M-01..M-50) and hypothesis
(H-01..H-29) of the KI-07 reference model into a scenario with a predicted result,
and runs them against the model. Phase 1 (the same harness against hosted ECR via
GitHub Actions) runs only under a separate owner authorisation.

Only ``model_backend`` imports the KI-07 model; the rest is model-free so the
phase-1 test branch can carry it.
"""
