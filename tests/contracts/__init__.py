"""Contract tests: V2 catalog behavior against recorded V1 fixtures.

These tests never reach the network or AWS. Tests that exercise the canonical
catalog import ``distroless_factory.catalog.units`` and skip ONLY when that
module is absent (it is delivered in parallel by CO-01); after integration no
skip may remain (CL-03 acceptance).
"""
