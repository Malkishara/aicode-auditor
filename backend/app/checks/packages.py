import asyncio
import re
import sys
from dataclasses import dataclass
from urllib.parse import quote

import httpx

from app.checks.diff_utils import is_comment_line, iter_added_lines
from app.models import ChangedFile, Finding, Severity

_PYTHON_IMPORT_TO_PACKAGE = {
    "bs4": "beautifulsoup4",
    "cv2": "opencv-python",
    "PIL": "pillow",
    "sklearn": "scikit-learn",
    "yaml": "pyyaml",
}
_NODE_BUILTINS = frozenset(
    {
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "module",
        "net",
        "os",
        "path",
        "process",
        "punycode",
        "querystring",
        "readline",
        "stream",
        "string_decoder",
        "timers",
        "tls",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "worker_threads",
        "zlib",
    }
)
_PY_FROM_IMPORT = re.compile(
    r"^\s*from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\b"
)
_PY_IMPORT = re.compile(r"^\s*import\s+(.+)")
_JS_IMPORT = re.compile(
    r"""^\s*import\s+(?:type\s+)?(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]"""
)
_JS_REQUIRE = re.compile(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_REQUIREMENT = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,.-]+\])?)"
    r"\s*(?:(?:===|==|~=|!=|<=|>=|<|>|;).*)?$"
)
_PACKAGE_JSON_DEPENDENCY = re.compile(
    r"""^\s*["'](?P<name>@[^/'"]+/[^'"]+|[^'"]+)["']\s*:\s*"""
    r"""["'](?P<version>[^'"]+)["']\s*,?\s*$"""
)
_PACKAGE_JSON_VERSION = re.compile(
    r"^(?:[*^~<>=!v\d]|workspace:|file:|link:|npm:|latest)",
    re.IGNORECASE,
)
_PACKAGE_CACHE: dict[tuple[str, str], bool] = {}
@dataclass(frozen=True)
class PackageReference:
    ecosystem: str
    name: str
    filename: str
    line: int
    snippet: str


def _python_package_name(import_name: str) -> str | None:
    root = import_name.split(".", 1)[0]
    if root in sys.stdlib_module_names:
        return None
    return _PYTHON_IMPORT_TO_PACKAGE.get(root, root.lower())


def _node_package_name(import_name: str) -> str | None:
    if import_name.startswith((".", "/")):
        return None
    if import_name.startswith("node:"):
        return None
    first_part = import_name.split("/", 1)[0]
    if first_part in _NODE_BUILTINS:
        return None
    if first_part.startswith("@") and "/" in import_name:
        return "/".join(import_name.split("/")[:2])
    return first_part


def _add_reference(
    references: list[PackageReference],
    ecosystem: str,
    name: str | None,
    changed_file: ChangedFile,
    line_number: int,
    line: str,
) -> None:
    if not name:
        return
    if ecosystem == "python":
        name = re.sub(r"[-_.]+", "-", name).lower()
    references.append(
        PackageReference(
            ecosystem=ecosystem,
            name=name,
            filename=changed_file.filename,
            line=line_number,
            snippet=line.strip()[:240],
        )
    )


def _extract_python_imports(line: str) -> list[str]:
    from_match = _PY_FROM_IMPORT.match(line)
    if from_match:
        return [from_match.group(1)]

    import_match = _PY_IMPORT.match(line)
    if not import_match:
        return []

    imports: list[str] = []
    for imported in import_match.group(1).split(","):
        module = imported.strip().split()[0].split(" as ", 1)[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", module):
            imports.append(module)
    return imports


def _extract_references(files: list[ChangedFile]) -> list[PackageReference]:
    references: list[PackageReference] = []
    for changed_file in files:
        filename = changed_file.filename.lower()
        if not changed_file.patch:
            continue

        for line_number, line in iter_added_lines(changed_file.patch):
            if is_comment_line(line):
                continue
            if filename.endswith(".py"):
                for import_name in _extract_python_imports(line):
                    _add_reference(
                        references,
                        "python",
                        _python_package_name(import_name),
                        changed_file,
                        line_number,
                        line,
                    )
                continue

            if filename.endswith((".js", ".jsx", ".ts", ".tsx")):
                imported_modules = [
                    match.group(1)
                    for pattern in (_JS_IMPORT, _JS_REQUIRE)
                    if (match := pattern.search(line))
                ]
                for import_name in imported_modules:
                    _add_reference(
                        references,
                        "npm",
                        _node_package_name(import_name),
                        changed_file,
                        line_number,
                        line,
                    )
                continue

            if filename.endswith("requirements.txt"):
                requirement = line.strip()
                if (
                    not requirement
                    or requirement.startswith(("#", "-", "git+", "http:", "https:"))
                ):
                    continue
                match = _REQUIREMENT.match(requirement)
                if match:
                    package_name = match.group(1).split("[", 1)[0]
                    _add_reference(
                        references,
                        "python",
                        _PYTHON_IMPORT_TO_PACKAGE.get(
                            package_name, package_name.lower()
                        ),
                        changed_file,
                        line_number,
                        line,
                    )
                continue

            if filename.endswith("package.json"):
                dependency = _PACKAGE_JSON_DEPENDENCY.match(line)
                if (
                    dependency
                    and dependency.group("name").lower() not in {"name", "version"}
                    and _PACKAGE_JSON_VERSION.match(dependency.group("version"))
                ):
                    _add_reference(
                        references,
                        "npm",
                        _node_package_name(dependency.group("name")),
                        changed_file,
                        line_number,
                        line,
                    )

    return references


def _registry_url(ecosystem: str, package_name: str) -> str:
    if ecosystem == "python":
        return f"https://pypi.org/pypi/{quote(package_name, safe='')}/json"
    return f"https://registry.npmjs.org/{quote(package_name, safe='@')}"


async def _package_exists(
    ecosystem: str,
    package_name: str,
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
) -> bool | None:
    cache_key = (ecosystem, package_name)
    if cache_key in _PACKAGE_CACHE:
        return _PACKAGE_CACHE[cache_key]

    async with semaphore:
        try:
            response = await client.get(
                _registry_url(ecosystem, package_name),
                timeout=5.0,
            )
        except httpx.HTTPError:
            return None

    if response.status_code == 404:
        _PACKAGE_CACHE[cache_key] = False
        return False
    if response.is_success:
        _PACKAGE_CACHE[cache_key] = True
        return True
    return None


async def _verify_packages(
    references: list[PackageReference],
    client: httpx.AsyncClient,
) -> list[Finding]:
    unique_packages = sorted(
        {(reference.ecosystem, reference.name) for reference in references}
    )
    semaphore = asyncio.Semaphore(5)
    package_results = await asyncio.gather(
        *(
            _package_exists(ecosystem, name, client, semaphore)
            for ecosystem, name in unique_packages
        )
    )
    exists_by_package = dict(zip(unique_packages, package_results))

    findings: list[Finding] = []
    for reference in references:
        if exists_by_package.get((reference.ecosystem, reference.name)) is not False:
            continue
        findings.append(
            Finding(
                id=f"unknown_package:{reference.ecosystem}:{reference.name}:{reference.filename}:{reference.line}",
                category="package",
                severity=Severity.CRITICAL,
                title="Possible hallucinated package (slopsquatting risk)",
                description=(
                    f"The {reference.ecosystem} package "
                    f"{reference.name!r} was not found in its public registry."
                ),
                file=reference.filename,
                line=reference.line,
                snippet=reference.snippet,
                suggestion="Verify the package name and use a known, trusted dependency.",
                source="rule",
            )
        )
    return findings


async def check_packages(
    files: list[ChangedFile],
    client: httpx.AsyncClient | None = None,
) -> list[Finding]:
    """Check added dependency references against PyPI and npm."""
    references = _extract_references(files)
    if not references:
        return []

    if client is not None:
        return await _verify_packages(references, client)

    async with httpx.AsyncClient(timeout=5.0) as registry_client:
        return await _verify_packages(references, registry_client)
