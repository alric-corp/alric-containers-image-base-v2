"""``python -P -m hosted.s3_conformance plan|run`` (CL-11 §9.2)."""
import sys

from hosted.s3_conformance.runner import main

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
