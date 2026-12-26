"""Show a line above every page when the version is a beta."""

import re
import runpy
from pathlib import Path


def on_config(config):
    path = Path(__file__).parent / "redc" / "_version.py"
    version = runpy.run_path(str(path))["__version__"]
    config.extra["beta"] = version if re.search("[a-z]", version) else None
    return config
