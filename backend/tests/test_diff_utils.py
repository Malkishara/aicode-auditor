from app.checks.diff_utils import iter_added_lines


def test_iter_added_lines_tracks_new_file_lines_across_hunks() -> None:
    patch = (
        "diff --git a/example.py b/example.py\n"
        "--- a/example.py\n"
        "+++ b/example.py\n"
        "@@ -1,3 +1,4 @@\n"
        " context\n"
        "-removed\n"
        "+first addition\n"
        "+second addition\n"
        "@@ -10,2 +11,3 @@ function\n"
        " context\n"
        "+third addition\n"
        " context\n"
    )

    assert list(iter_added_lines(patch)) == [
        (2, "first addition"),
        (3, "second addition"),
        (12, "third addition"),
    ]
