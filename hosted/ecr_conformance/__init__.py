"""KI-10: the hosted conformance of the CO-08 ECR adapter and driver (CL-13 §11 and §13.2).

``run_conformance`` is the harness and ``images`` the deterministic test images; ``oidc_token`` writes the
GitHub OIDC token of the dispatch workflow. Outside ``tests/`` and outside the installed package
(``packages.find`` only looks at ``src``), parallel to the other hosted conformances.
"""
