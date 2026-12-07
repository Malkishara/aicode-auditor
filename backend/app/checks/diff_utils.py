import re
from collections.abc import Iterator


_HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def is_comment_line(line: str) -> bool:
    return line.lstrip().startswith(("#", "//"))


def iter_added_lines(patch: str) -> Iterator[tuple[int, str]]:
    """Yield added source lines with their line numbers in the new file."""
    new_line_number: int | None = None

    for line in patch.splitlines():
        hunk = _HUNK_HEADER.match(line)
        if hunk:
            new_line_number = int(hunk.group(1))
            continue
        if new_line_number is None:
            continue

        if line.startswith("+"):
            if not line.startswith("+++"):
                yield new_line_number, line[1:]
            new_line_number += 1
        elif line.startswith(" "):
            new_line_number += 1
