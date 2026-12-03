"""Pytest configuration for the sample package.

Adds this directory to ``sys.path`` so that ``import experiment`` works no
matter which directory pytest is launched from (project root or here).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
