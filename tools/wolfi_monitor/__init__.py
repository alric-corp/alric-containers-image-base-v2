"""Monitor of the Wolfi public channel (KI-17, slices 1 and 1b).

Turns the one-off KI-13 cross-match into a routine: announced withdrawal lists
against image locks, by exact APK file name, plus the package -> origin ->
recipe mapping, so an isolated recipe 404 never becomes an alarm. Slice 1b
adds, for an origin without recipe, the clause of notice 78666 and an
estimated removal date, marked as an inference (``policy.py``). Standard
library only. The network is used only by ``coletar``, with GET to the hosts
in ``fetch.ALLOWED_HOSTS``; everything else reads local files. See RUNBOOK.md.
"""
__version__ = '1.2.1'
