"""Map each tool's ecosystem names to one canonical name so OSV-Scanner and Trivy results merge."""

_ECOSYSTEM = {
    "pip": "pypi", "pipenv": "pypi", "poetry": "pypi", "uv": "pypi", "python-pkg": "pypi", "pypi": "pypi",
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "node-pkg": "npm",
    "gomod": "go", "gobinary": "go", "go": "go",
    "pom": "maven", "gradle": "maven", "jar": "maven", "maven": "maven", "sbt": "maven",
    "cargo": "crates.io", "rust-binary": "crates.io", "crates.io": "crates.io",
    "composer": "packagist", "composer-vendor": "packagist", "packagist": "packagist",
    "bundler": "rubygems", "gemspec": "rubygems", "rubygems": "rubygems",
    "nuget": "nuget", "dotnet-core": "nuget", "packages-props": "nuget",
    "pub": "pub", "hex": "hex", "mix": "hex", "swift": "swifturl", "cocoapods": "cocoapods", "conan": "conan",
}


def canonical_ecosystem(value: str) -> str:
    v = (value or "").strip().lower()
    return _ECOSYSTEM.get(v, v)


def canonical_package(ecosystem: str, name: str) -> str:
    n = (name or "").strip()
    if ecosystem == "pypi":
        return n.lower().replace("_", "-").replace(".", "-")
    if ecosystem in ("npm", "go", "crates.io", "rubygems", "packagist", "nuget", "maven"):
        return n.lower()
    return n


def canonical_vuln_id(ids: list[str]) -> str:
    """Prefer the lowest CVE, then GHSA, then anything else, so different tools agree."""
    uniq = sorted({i.strip() for i in ids if i and i.strip()})
    cves = [i for i in uniq if i.upper().startswith("CVE-")]
    if cves:
        return min(cves, key=lambda c: tuple(int(x) if x.isdigit() else 0 for x in c.split("-")[1:]))
    ghsa = [i for i in uniq if i.upper().startswith("GHSA-")]
    if ghsa:
        return ghsa[0]
    return uniq[0] if uniq else ""


def version_key(v: str) -> tuple:
    """Loose version ordering for display ('upgrade to'); not a full semver/PEP 440 implementation."""
    out = []
    for part in v.replace("-", ".").replace("+", ".").split("."):
        out.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return tuple(out)
