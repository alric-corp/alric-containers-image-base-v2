"""Contract tests for the deterministic Melange and Apko recipe generator (#255, #214, #217).

Verifies offline that the generator reproduces pipeline/melange/image-base-nodejs-24.yaml
byte-for-byte from the versioned official evidence in pipeline/release/nodejs24/, without
modifying the original recipe or breaking any route contract.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.recipe_generator import (
    RecipeGenerationError,
    evaluate_release,
    generate_recipe,
    prepare_mechanical_pr_contract,
    resolve_node_release_from_evidence,
    verify_recipe_pins,
)


class RecipeGeneratorNode24ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.definition = resolve_node_release_from_evidence(repo_root=ROOT, unit="nodejs24")
        cls.original_recipe = (
            ROOT / "pipeline" / "melange" / ("image-base-nodejs-" + "24.yaml")
        ).read_bytes()

    def test_deterministic_reproduction_of_approved_node24_recipe(self) -> None:
        result = generate_recipe(self.definition)
        self.assertTrue(result.eligibility.eligible)
        self.assertEqual(result.eligibility.status, "ELIGIBLE")
        self.assertEqual(result.melange_recipe_bytes, self.original_recipe)
        self.assertEqual(
            result.yaml_sha256,
            hashlib.sha256(self.original_recipe).hexdigest(),
        )
        assert result.melange_recipe_yaml is not None
        assert result.release_lock is not None
        check = verify_recipe_pins(result.melange_recipe_yaml, result.release_lock.pins_text)
        self.assertTrue(check.passed, check.output)

    def test_hold_and_refusal_contracts_for_218_consumer(self) -> None:
        contract = prepare_mechanical_pr_contract(self.definition)
        self.assertTrue(contract["eligibility"]["eligible"])
        self.assertTrue(contract["d21_window_independent"])

        # Missing coverage -> HOLD
        no_cov = replace(
            self.definition,
            coverage_metadata=replace(
                self.definition.coverage_metadata,
                assessment_present=False,
                assessment_sha256=None,
            ),
        )
        hold_res = evaluate_release(no_cov)
        self.assertFalse(hold_res.eligibility.eligible)
        self.assertEqual(hold_res.eligibility.status, "HOLD")
        self.assertTrue(hold_res.eligibility.hold_required)

        # Gate bypass -> REFUSED
        with self.assertRaises(RecipeGenerationError) as ctx:
            generate_recipe(
                replace(
                    self.definition,
                    gate_policy=replace(self.definition.gate_policy, trust_gate_required=False),
                )
            )
        self.assertEqual(ctx.exception.code, "GATE_BYPASS_REFUSED")


if __name__ == "__main__":
    unittest.main()
