"""Label finding paths by likely context. Never drops findings."""
from __future__ import annotations

import re
from pathlib import PurePosixPath

VENDOR_RE = re.compile(
    r"(^|/)(third_party|third-party|vendor|vendors|node_modules|bower_components|"
    r"external|extern|deps|pods|carthage|site-packages|venv|\.venv)(/|$)"
)
TEST_RE = re.compile(
    r"(^|/)(test|tests|__tests__|spec|specs|testdata|test-data|fixtures?|mocks?)(/|$)"
    r"|(^|/)(test_.*|.*_test\.[^/]+|.*\.test\.[^/]+|.*\.spec\.[^/]+|fake_.*|mock_.*)$"
)
DOCS_RE = re.compile(r"(^|/)(docs?|documentation|man|examples?|samples?)(/|$)")
DOC_EXTENSIONS = {".md", ".rst", ".txt", ".html", ".htm", ".adoc", ".xcscmblueprint"}


def classify_path(path: str) -> str:
    normalized = (path or "").replace("\\", "/").lower()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    normalized = re.sub(r":\d+$", "", normalized)
    if VENDOR_RE.search(normalized):
        return "likely_vendor"
    if TEST_RE.search(normalized):
        return "likely_test"
    if DOCS_RE.search(normalized):
        return "likely_docs"
    if PurePosixPath(normalized).suffix in DOC_EXTENSIONS:
        return "likely_docs"
    return "unknown"
