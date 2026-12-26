---
description: Install RedC with pip on Python 3.10 or newer. The wheels bundle libcurl, so there is nothing else to set up.
---

# Installation

RedC needs Python 3.10 or newer.

```bash
pip install redc
```

Published wheels bundle libcurl. RedC installs [trustifi](https://github.com/AYMENJD/trustifi) for certificate verification.

## From a checkout

A source install needs a C++ compiler, CMake, and libcurl 8.6 or newer with development headers.

```bash
pip install -e .
```

## This site

```bash
pip install -e ".[docs]"
properdocs serve
```

Next, [make your first request](quickstart.md).
