"""Run the home page samples and save what they print.

Run ``python docs/snippets/record_outputs.py`` to refresh ``outputs.json``.
"""

import json
import subprocess
import sys
from pathlib import Path

SNIPPETS = Path(__file__).parent

outputs = {
    path.name: subprocess.run(
        [sys.executable, path], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.splitlines()
    for path in sorted(SNIPPETS.glob("*-*.py"))
}
(SNIPPETS / "outputs.json").write_text(
    json.dumps(outputs, indent=2) + "\n", encoding="utf-8"
)
