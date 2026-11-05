"""KI-08: the hosted S3 conformance of CL-11 §9 (runner and scenarios).

Outside ``tests/`` and outside the installed package (CL-11 §9.1). It runs only as
``python -P -m hosted.s3_conformance plan|run`` with ``PYTHONPATH`` set to the checkout,
in the job of ``.github/workflows/ki08-s3-conformance.yml``, which assumes the single
pipeline role through GitHub OIDC (owner decisions 6631481817 and 6637974319 on #20).
"""
