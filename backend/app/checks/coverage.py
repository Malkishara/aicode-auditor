from app.models import ChangedFile, SkippedFile

_LOCKFILES = frozenset(
    {
        "bun.lock",
        "bun.lockb",
        "cargo.lock",
        "composer.lock",
        "deno.lock",
        "gemfile.lock",
        "go.sum",
        "gradle.lockfile",
        "mix.lock",
        "npm-shrinkwrap.json",
        "package-lock.json",
        "packages.lock.json",
        "pipfile.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "podfile.lock",
        "uv.lock",
        "yarn.lock",
    }
)
_BINARY_EXTENSIONS = frozenset(
    {
        ".avi",
        ".bin",
        ".bmp",
        ".class",
        ".dll",
        ".doc",
        ".docx",
        ".exe",
        ".gif",
        ".gz",
        ".ico",
        ".jar",
        ".jpeg",
        ".jpg",
        ".mov",
        ".mp3",
        ".mp4",
        ".pdf",
        ".png",
        ".psd",
        ".so",
        ".tar",
        ".ttf",
        ".webp",
        ".woff",
        ".woff2",
        ".xls",
        ".xlsx",
        ".zip",
    }
)
_SUPPORTED_EXTENSIONS = {
    ".java": "Java",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".py": "Python",
    ".properties": "Properties",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".xml": "XML",
    ".yaml": "YAML",
    ".yml": "YAML",
}


def _extension(filename: str) -> str:
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1]
    return "." + basename.rsplit(".", 1)[-1].lower() if "." in basename else ""


def is_lockfile(filename: str) -> bool:
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return basename in _LOCKFILES


def is_binary_file(filename: str) -> bool:
    return _extension(filename) in _BINARY_EXTENSIONS


def skip_reason(filename: str, patch: str | None) -> str | None:
    if is_lockfile(filename):
        return "lockfile"

    extension = _extension(filename)
    if is_binary_file(filename):
        return "binary file"
    if extension not in _SUPPORTED_EXTENSIONS:
        return "language not supported by rule checks"
    if not patch:
        return "diff unavailable"
    return None


def coverage_for_files(
    files: list[ChangedFile],
) -> tuple[int, list[SkippedFile], list[str]]:
    analyzed = 0
    skipped: list[SkippedFile] = []
    languages: set[str] = set()

    for changed_file in files:
        reason = skip_reason(changed_file.filename, changed_file.patch)
        if reason is not None:
            skipped.append(SkippedFile(file=changed_file.filename, reason=reason))
            continue

        analyzed += 1
        languages.add(_SUPPORTED_EXTENSIONS[_extension(changed_file.filename)])

    return analyzed, skipped, sorted(languages)
