"""Catalog support records of Factory Distroless V2 (KI-18, slice 1).

One record per catalog unit, with the four channels of KI-18 §2: upstream support,
maintenance in the public Wolfi channel, fix available and fix installable on each
architecture. Every state carries dated evidence and every record a ``review_by`` with
owner and due date. README.md is the contract; ``schema`` fixes the names and
``validate`` the rules.

Standard library only. This package never imports ``distroless_factory``, never touches
the network and never reads the clock: the reference date is always an input.
"""
from .validate import Problem, Result, validate_document, validate_text

__all__ = ['Problem', 'Result', 'validate_document', 'validate_text']
