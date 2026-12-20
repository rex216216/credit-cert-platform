"""
CI/CD pipeline — run from project root.

    python ci_pipeline.py --static-only
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
script = ROOT / "files_implemented" / "ci_pipeline.py"
sys.exit(subprocess.call([sys.executable, str(script), *sys.argv[1:]], cwd=ROOT))
