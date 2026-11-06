"""Monitor of the Wolfi public channel (KI-17, slice 1).

Turns the one-off KI-13 cross-match into a routine: announced withdrawal lists
against image locks, by exact APK file name, plus the package -> origin ->
recipe mapping, so an isolated recipe 404 never becomes an alarm. Standard
library only. The network is used only by ``coletar``, with GET to the hosts
in ``fetch.ALLOWED_HOSTS``; everything else reads local files. See RUNBOOK.md.
"""
__version__ = '1.1.0'
