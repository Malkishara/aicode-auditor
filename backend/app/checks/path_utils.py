import fnmatch
from pathlib import PurePosixPath


_TEST_DIRECTORY_NAMES = frozenset({"tests", "test", "__tests__", "fixtures"})
_TEST_FILENAME_SUFFIXES = (
    ".test.ts",
    ".test.js",
    ".spec.ts",
    ".spec.js",
)


def _normalize_path(path: str) -> str:
    return str(PurePosixPath(path.replace("\\", "/"))).lower()


def is_test_path(path: str) -> bool:
    """Return whether a path uses a conventional test or fixture location/name."""
    normalized = _normalize_path(path)
    parts = normalized.split("/")
    filename = parts[-1]

    return (
        any(part in _TEST_DIRECTORY_NAMES for part in parts[:-1])
        or (filename.startswith("test_") and filename.endswith(".py"))
        or (filename.endswith("_test.py"))
        or filename.endswith(_TEST_FILENAME_SUFFIXES)
    )


def matches_ignore_paths(path: str, ignore_paths: list[str] | None) -> bool:
    if not ignore_paths:
        return False

    normalized_path = _normalize_path(path)
    for pattern in ignore_paths:
        normalized_pattern = pattern.replace("\\", "/").lower()
        if fnmatch.fnmatchcase(normalized_path, normalized_pattern):
            return True
        if normalized_pattern.startswith("**/") and fnmatch.fnmatchcase(
            normalized_path, normalized_pattern[3:]
        ):
            return True
    return False
