"""Concrete I/O behind the adapters' transports and the Clock port (CL-08, CL-11, CL-13).

The only non-pure capability. Pure capabilities never import it; the composition root
(CL-09) wires its drivers into the adapters. Third-party modules come from the optional
extra ``aws`` and are confined here (tests/architecture/test_boundaries.py).
"""
