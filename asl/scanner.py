"""File discovery and orchestration of all rule modules."""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .gradle_scan import scan_gradle
from .manifest_scan import scan_manifest
from .models import Finding, Hit, Severity
from .netconfig_scan import is_network_config, scan_network_config
from .rules import RULES, make_finding
from .source_rules import scan_source
from .utils import is_suppressed, line_of, snippet_for

if TYPE_CHECKING:  # pragma: no cover
    from .config import Config, CustomRule

SKIP_DIRS = {
    ".git", ".gradle", ".idea", "build", "node_modules", "__pycache__",
    "venv", ".venv", ".mypy_cache", "asl-reports",
}
MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass
class ScanResult:
    root: str
    findings: List[Finding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    files_scanned: int = 0
    baselined: int = 0  # findings hidden because they are in the baseline

    def counts(self) -> Dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out

    def highest(self) -> Optional[Severity]:
        return max((f.severity for f in self.findings), default=None)


def _classify(path: Path, rel: str) -> Optional[str]:
    name = path.name
    if name == "AndroidManifest.xml":
        return "manifest"
    if path.suffix == ".xml" and "/res/xml/" in "/" + rel:
        return "xml"
    if path.suffix in (".java", ".kt"):
        return "source"
    if name.endswith(".gradle") or name.endswith(".gradle.kts"):
        return "gradle"
    return None


def _glob_match(rel: str, patterns: Sequence[str]) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g) for g in patterns)


class Scanner:
    def __init__(self, ignore_rules: Iterable[str] = (), excludes: Sequence[str] = (),
                 min_severity: Severity = Severity.INFO, config: "Optional[Config]" = None) -> None:
        self.config = config
        self.ignore_rules: Set[str] = {r.strip().upper() for r in ignore_rules if r.strip()}
        self.excludes = list(excludes)
        self.min_severity = min_severity
        self.overrides: Dict[str, Severity] = {}
        self.custom: "List[CustomRule]" = []
        if config is not None:
            self.ignore_rules |= set(config.ignore_rules)
            self.excludes += list(config.exclude)
            self.overrides = dict(config.severity_overrides)
            self.custom = list(config.custom_rules)

    # ------------------------------------------------------------ discovery
    def _iter_files(self, root: Path) -> Iterator[Tuple[Path, str]]:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                rel = p.relative_to(root).as_posix()
                if any(fnmatch.fnmatch(rel, pat) for pat in self.excludes):
                    continue
                yield p, rel

    def _custom_for(self, rel: str) -> "List[CustomRule]":
        return [c for c in self.custom if _glob_match(rel, c.files)]

    def _kind(self, path: Path, rel: str) -> Optional[str]:
        kind = _classify(path, rel)
        if kind is None and self._custom_for(rel):
            return "custom"
        return kind

    def _candidates(self, path: str) -> Iterable[Tuple[Path, str]]:
        root = Path(path)
        if root.is_file():
            return [(root, root.name)]
        return self._iter_files(root)

    def relevant_files(self, path: str) -> List[Tuple[Path, str]]:
        """Files the scanner would look at (used by watch mode to detect changes)."""
        return [(p, rel) for p, rel in self._candidates(path) if self._kind(p, rel)]

    # ----------------------------------------------------------------- scan
    def scan(self, path: str) -> ScanResult:
        root = Path(path)
        if not root.exists():
            raise FileNotFoundError(f"path does not exist: {path}")

        result = ScanResult(root=str(root))
        seen: Set[Tuple[str, str, int, str]] = set()
        for fpath, rel in self._candidates(path):
            kind = self._kind(fpath, rel)
            if kind is None:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    result.warnings.append(f"{rel}: skipped (file larger than 2 MB)")
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                result.warnings.append(f"{rel}: could not read ({exc})")
                continue

            hits: List[Hit] = []
            if kind == "manifest":
                hits, warns = scan_manifest(text)
                result.warnings.extend(f"{rel}: {w}" for w in warns)
            elif kind == "xml":
                if is_network_config(text):
                    hits, warns = scan_network_config(text)
                    result.warnings.extend(f"{rel}: {w}" for w in warns)
                elif not self._custom_for(rel):
                    continue
            elif kind == "source":
                hits = scan_source(text)
            elif kind == "gradle":
                hits = scan_gradle(text)

            for cr in self._custom_for(rel):
                for m in cr.pattern.finditer(text):
                    hits.append(Hit(cr.rule.id, line_of(text, m.start())))

            result.files_scanned += 1
            lines = text.splitlines()
            for hit in hits:
                if hit.rule_id in self.ignore_rules:
                    continue
                finding = make_finding(
                    hit.rule_id, rel, hit.line,
                    hit.snippet if hit.snippet is not None else snippet_for(lines, hit.line),
                    message=hit.message, severity=self.overrides.get(hit.rule_id, hit.severity),
                )
                if finding.severity < self.min_severity:
                    continue
                if is_suppressed(lines, hit.line, hit.rule_id):
                    continue
                key = (finding.rule_id, finding.file, finding.line, finding.message)
                if key in seen:
                    continue
                seen.add(key)
                result.findings.append(finding)

        result.findings.sort(key=lambda f: (-int(f.severity), f.file, f.line, f.rule_id))
        return result


def rule_ids() -> List[str]:
    return sorted(RULES)
