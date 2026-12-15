import httpx
import pytest

from app.checks.packages import check_packages
from app.models import ChangedFile


def _file(filename: str, line: str) -> ChangedFile:
    return ChangedFile(
        filename=filename,
        status="modified",
        additions=1,
        deletions=0,
        patch=f"@@ -1,0 +1 @@\n+{line}\n",
    )


def _file_with_lines(filename: str, lines: list[str]) -> ChangedFile:
    patch = f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join(
        f"+{line}" for line in lines
    )
    return ChangedFile(
        filename=filename,
        status="modified",
        additions=len(lines),
        deletions=0,
        patch=patch,
    )


@pytest.mark.asyncio
async def test_hallucinated_package_is_reported_from_pypi() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "pypi.org"
        assert request.url.path == "/pypi/notareal-package-xyz-937/json"
        return httpx.Response(404, request=request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages(
            [_file("requirements.txt", "notareal_package_xyz_937==1.0")],
            client=client,
        )

    assert len(findings) == 1
    assert findings[0].title == "Possible hallucinated package (slopsquatting risk)"
    assert findings[0].category == "package"
    assert findings[0].severity.value == "critical"
    assert findings[0].file == "requirements.txt"
    assert findings[0].line == 1


@pytest.mark.asyncio
async def test_existing_npm_package_is_not_reported() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "registry.npmjs.org"
        assert request.url.path == "/known-npm-package-349"
        return httpx.Response(200, json={"name": "known-npm-package-349"}, request=request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages(
            [_file("src/index.js", "import thing from 'known-npm-package-349'")],
            client=client,
        )

    assert findings == []


@pytest.mark.asyncio
async def test_python_standard_library_import_is_ignored() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail(f"Registry should not be called for stdlib: {request.url}")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages(
            [_file("src/example.py", "import json")],
            client=client,
        )

    assert findings == []


@pytest.mark.asyncio
async def test_slash_comment_require_is_ignored() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail(f"Registry should not be called for a comment: {request.url}")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages(
            [_file("src/index.js", "  // require('not-a-real-package')")],
            client=client,
        )

    assert findings == []


@pytest.mark.asyncio
async def test_registry_network_error_does_not_report_package() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("registry unavailable", request=request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages(
            [_file("src/example.py", "import network_failure_package_425")],
            client=client,
        )

    assert findings == []


@pytest.mark.asyncio
async def test_import_mapping_node_builtins_and_package_json_dependencies() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(request.url.path)
        return httpx.Response(200, json={}, request=request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages(
            [
                _file("src/example.py", "import yaml"),
                _file("src/index.js", "import fs from 'node:fs'"),
                _file("package.json", '"sample-dep-837": "^1.2.3",'),
            ],
            client=client,
        )

    assert findings == []
    assert set(requested) == {"/pypi/pyyaml/json", "/sample-dep-837"}


@pytest.mark.asyncio
async def test_imported_python_package_mapping_detects_missing_package() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/pypi/beautifulsoup4/json"
        return httpx.Response(404, request=request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages(
            [_file("src/example.py", "from bs4 import BeautifulSoup")],
            client=client,
        )

    assert len(findings) == 1
    assert findings[0].description.find("beautifulsoup4") >= 0


@pytest.mark.asyncio
async def test_maven_pom_dependency_404_is_reported() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "repo1.maven.org"
        assert request.url.path == (
            "/maven2/com/example/fake-auditor-lib/maven-metadata.xml"
        )
        return httpx.Response(404, request=request)

    pom = _file_with_lines(
        "pom.xml",
        [
            "<dependencies>",
            "  <dependency>",
            "    <groupId>com.example</groupId>",
            "    <artifactId>fake-auditor-lib</artifactId>",
            "    <version>1.0.0</version>",
            "  </dependency>",
            "</dependencies>",
        ],
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages([pom], client=client)

    assert len(findings) == 1
    assert findings[0].title == "Possible hallucinated package (slopsquatting risk)"
    assert findings[0].severity.value == "critical"
    assert findings[0].file == "pom.xml"


@pytest.mark.asyncio
async def test_gradle_dependency_with_maven_200_is_not_reported() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == (
            "/maven2/org/example/known-auditor-lib/maven-metadata.xml"
        )
        return httpx.Response(200, text="<metadata/>", request=request)

    gradle = _file(
        "build.gradle",
        "implementation 'org.example:known-auditor-lib:2.1.0'",
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        findings = await check_packages([gradle], client=client)

    assert findings == []
