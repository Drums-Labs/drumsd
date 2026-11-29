"""Holds the drumsd name on PyPI. The daemon installs from a signed release; the SDK is drums-sdk (import drums)."""

INSTALL = "https://github.com/Drums-Labs/drumsd/blob/main/docs/install.md"


def main() -> int:
    print(
        "drumsd is a Linux daemon: install it on a Linux host from a signed release:\n"
        f"  {INSTALL}\n"
        "The Python SDK (installed with this package) is `import drums`; see https://pypi.org/project/drums-sdk/"
    )
    return 0
