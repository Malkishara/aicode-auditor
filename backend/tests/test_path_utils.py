import pytest

from app.checks.path_utils import is_test_path, matches_ignore_paths


@pytest.mark.parametrize(
    "path",
    [
        "tests/unit/module.py",
        "src/test/module.ts",
        "src/__tests__/module.js",
        "src/fixtures/example.json",
        "src/test_helpers.py",
        "src/module_test.py",
        "src/module.test.ts",
        "src/module.test.js",
        "src/module.spec.ts",
        "src/module.spec.js",
        r"src\tests\module.py",
    ],
)
def test_is_test_path_recognizes_test_conventions(path: str) -> None:
    assert is_test_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "src/testing/module.py",
        "src/tests_helper/module.py",
        "src/module.py",
        "src/module.spec.jsx",
    ],
)
def test_is_test_path_does_not_match_unlisted_conventions(path: str) -> None:
    assert not is_test_path(path)


def test_matches_ignore_paths_normalizes_separators_and_globs() -> None:
    assert matches_ignore_paths(
        r"src\generated\bundle.js",
        ["**/generated/**"],
    )
    assert not matches_ignore_paths("src/app.js", ["**/generated/**"])
