"""Factory Distroless V2.

Capabilities live in subpackages (``catalog`` today). Domain code is pure;
infrastructure enters only through explicit adapters and the command line.
"""

from distroless_factory._build_info import VERSION as __version__
