#!/usr/bin/env python3
"""galaxyfallback: audit an Ansible project for registry single point of failure.

Ansible Galaxy went offline Dec 26, 2026 after a security incident confirmed
Dec 28. Of 836 public requirements.yml files checked Dec 28, 443 (53%) cannot
install without Galaxy, 354 (42%) install offline via the ansible 15.1.0 PyPI
bundle (92 collections), and only 39 (5%) avoid Galaxy entirely.

Usage:
  python3 galaxyfallback.py scan [PATH] [--json] [--quiet] [--strict]
                                 [--bundle FILE] [--installed FILE]
  python3 galaxyfallback.py plan [PATH] [--json]

NOTE ON THE BUNDLE SNAPSHOT: BUNDLED_15_1_0 below is PARTIAL. Only 5 of the 92
collections shipped in the ansible 15.1.0 PyPI package are verified here.
Extend it with --bundle FILE (JSON object: name -> version) or --installed FILE
(output of `ansible-galaxy collection list --format json`, shape
{path: {name: {version: x}}}). Merge order: bundled < bundle file < installed.

Stdlib only, Python 3.9+, deterministic, no network.
Exit codes: 0 clean, 1 findings at/above threshold, 2 usage or parse error.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from urllib.parse import urlparse

# Partial snapshot: 5 of 92 collections verified. Extend with --bundle/--installed.
BUNDLED_15_1_0 = {
    "community.general": "14.1.0",
    "ansible.posix": "2.2.2",
    "community.docker": "5.4.1",
    "kubernetes.core": "6.6.0",
    "amazon.aws": "12.1.0",
}

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
NONGALAXY_TYPES = ("git", "url", "file", "dir", "subdirs")
KEY_RE = re.compile(r"^([A-Za-z_][\w\-]*)\s*:(?:\s+(.*))?$")
INLINE_RE = re.compile(r"^([A-Za-z0-9_]+\.[A-Za-z0-9_]+):(.+)$")
FORCE_RE = re.compile(r"(?:^|\s)(--force(?:-with-deps)?|-f|--upgrade|-U)(?=\s|=|$)")
GALAXY_HOST = "galaxy.ansible.com"


class UsageError(Exception):
    pass


# --------------------------------------------------------------------------
# file helpers


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        raise UsageError("cannot read %s: %s" % (path, exc.strerror or exc))


def load_json_object(path, what):
    text = read_text(path)
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UsageError("%s file %s is not valid JSON: %s" % (what, path, exc))
    if not isinstance(data, dict):
        raise UsageError("%s file %s must contain a JSON object" % (what, path))
    return data


def load_bundle(path):
    data = load_json_object(path, "bundle")
    out = {}
    for name, ver in data.items():
        if not isinstance(ver, str):
            raise UsageError("bundle file %s: version for %s must be a string" % (path, name))
        out[name] = ver
    return out


def load_installed(path):
    data = load_json_object(path, "installed")
    out = {}
    for _, cols in data.items():
        if not isinstance(cols, dict):
            continue
        for name, info in cols.items():
            if isinstance(info, dict) and isinstance(info.get("version"), str):
                out[name] = info["version"]
    return out


# --------------------------------------------------------------------------
# version matching

_VER_RE = re.compile(
    r"^v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?$"
)


def parse_version(text):
    """Return (numbers tuple, prerelease string) or None."""
    m = _VER_RE.match((text or "").strip())
    if not m:
        return None
    nums = tuple(int(x) for x in m.group(1).split("."))
    return nums, (m.group(2) or "")


def _cmp(a, b):
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _strip_zeros(nums):
    out = list(nums)
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return tuple(out)


def parse_spec(spec):
    """Return list of (op, nums, pre) clauses, [] for match-all, None if unparseable."""
    spec = (spec or "").strip()
    if spec in ("", "*"):
        return []
    clauses = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            return None
        if part == "*":
            continue
        m = re.match(r"^(>=|<=|==|!=|~=|>|<)?\s*(\S+)$", part)
        if not m:
            return None
        parsed = parse_version(m.group(2))
        if parsed is None:
            return None
        op = m.group(1) or "=="
        if op == "~=" and len(parsed[0]) < 2:
            return None
        clauses.append((op, parsed[0], parsed[1]))
    return clauses


def meets(version, spec):
    """True if version satisfies spec. Unparseable spec or version returns False."""
    clauses = parse_spec(spec)
    if clauses is None:
        return False
    parsed = parse_version(version)
    if parsed is None:
        return False
    nums, pre = parsed
    for op, cn, cpre in clauses:
        if op == "==":
            ok = _strip_zeros(nums) == _strip_zeros(cn) and pre == cpre
        elif op == "!=":
            ok = not (_strip_zeros(nums) == _strip_zeros(cn) and pre == cpre)
        elif op == ">=":
            ok = _cmp(nums, cn) >= 0
        elif op == "<=":
            ok = _cmp(nums, cn) <= 0
        elif op == ">":
            ok = _cmp(nums, cn) > 0
        elif op == "<":
            ok = _cmp(nums, cn) < 0
        else:  # ~=
            upper = cn[:-2] + (cn[-2] + 1,)
            ok = _cmp(nums, cn) >= 0 and _cmp(nums, upper) < 0
        if not ok:
            return False
    return True


# --------------------------------------------------------------------------
# requirements.yml subset parser


def strip_comment(text):
    quote = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'" and (i == 0 or not text[i - 1].isalnum()):
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
    return text.rstrip()


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_flow_map(text):
    inner = text.strip()
    if inner.startswith("{"):
        inner = inner[1:]
    if inner.endswith("}"):
        inner = inner[:-1]
    parts, cur, quote = [], [], None
    for ch in inner:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    out = {}
    for part in parts:
        m = KEY_RE.match(part.strip())
        if m:
            out[m.group(1)] = unquote(m.group(2) or "")
    return out


def parse_requirements(text):
    """Parse the requirements subset. Returns {'collections': [...], 'roles': [...]}.

    Each item is a dict of string values plus '_line' (1-based) and, for plain
    string items, '_str'. A bare top-level list is treated as roles.
    """
    result = {"collections": [], "roles": []}
    section = None  # None (bare), 'collections', 'roles', 'other'
    cur = None
    dash_indent = 0
    key_indent = None
    for no, raw in enumerate(text.splitlines(), 1):
        line = strip_comment(raw)
        body = line.strip()
        if not body or body in ("---", "..."):
            continue
        indent = len(line) - len(line.lstrip(" "))
        is_dash = body == "-" or body.startswith("- ") or body.startswith("-\t")
        if indent == 0 and not is_dash:
            m = KEY_RE.match(body)
            if m:
                section = m.group(1) if m.group(1) in ("collections", "roles") else "other"
            cur = None
            continue
        if is_dash and (cur is None or indent <= dash_indent):
            target = section or "roles"
            cur = None
            if target == "other":
                continue
            item_text = body[1:].strip()
            if not item_text:
                cur = {"_line": no}
                dash_indent, key_indent = indent, None
                result[target].append(cur)
                continue
            if item_text.startswith("{"):
                item = parse_flow_map(item_text)
                item["_line"] = no
                result[target].append(item)
                continue
            m = KEY_RE.match(item_text)
            if m:
                cur = {"_line": no, m.group(1): unquote(m.group(2) or "")}
                dash_indent = indent
                key_indent = line.index(item_text, indent + 1)
                result[target].append(cur)
            else:
                result[target].append({"_line": no, "_str": unquote(item_text)})
            continue
        if cur is not None and indent > dash_indent:
            if key_indent is None:
                key_indent = indent
            if indent <= key_indent:
                m = KEY_RE.match(body)
                if m:
                    cur[m.group(1)] = unquote(m.group(2) or "")
    return result


# --------------------------------------------------------------------------
# classification helpers


def url_like(text):
    low = (text or "").strip().lower()
    if not low:
        return False
    if low.startswith(("git+", "git@", "ssh://", "http://", "https://", "file://")):
        return True
    if "://" in low:
        return True
    if low.startswith(("/", "./", "../", "~")):
        return True
    base = low.split(",")[0]
    return base.endswith((".tar.gz", ".tgz", ".tar", ".git"))


def infer_kind(text):
    low = text.strip().lower()
    if low.startswith("file://"):
        return "file"
    if low.startswith(("git+", "git@", "ssh://")) or low.endswith(".git"):
        return "git"
    if low.endswith((".tar.gz", ".tgz", ".tar")):
        return "url" if "://" in low else "file"
    if "://" in low:
        return "url"
    if low.startswith(("/", "./", "../", "~")):
        return "dir"
    return "url"


def pin_quality(ref):
    ref = (ref or "").strip()
    if not ref:
        return "unpinned"
    if re.fullmatch(r"[0-9a-fA-F]{40}", ref):
        return "pinned-commit"
    if re.fullmatch(r"v?\d+\.\d+(\.\d+)?", ref):
        return "pinned-tag"
    return "floating-branch"


def hostname(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def describe_source(source):
    if "://" in source:
        return hostname(source) or "unknown"
    return source


def is_galaxy_source(source):
    if "://" in source:
        return hostname(source) == GALAXY_HOST
    return GALAXY_HOST in source.lower()


# --------------------------------------------------------------------------
# analysis


class Collector:
    def __init__(self):
        self.entries = []
        self.findings = []
        self.facts = {
            "galaxy_only": [],
            "mismatch": [],
            "git_refs": [],
            "git_collections": [],
            "unpinned": [],
            "bundled": [],
            "roles_galaxy": [],
            "roles_git_refs": [],
            "bad_spec": [],
            "ci_force": [],
            "cfg": "",
        }

    def entry(self, status, kind, name, detail, version, file, line):
        self.entries.append(
            {
                "status": status,
                "kind": kind,
                "name": name,
                "detail": detail,
                "version": version,
                "file": file,
                "line": line,
            }
        )

    def add(self, sev, rule, msg, file=None, line=None):
        self.findings.append(
            {"severity": sev, "rule": rule, "message": msg, "file": file, "line": line}
        )


def check_git_pin(col, kind_label, name, ref, rel, line):
    quality = pin_quality(ref)
    if quality == "unpinned":
        col.add(
            "HIGH",
            "git-unpinned",
            "%s %s has no ref; install takes the default branch" % (kind_label, name),
            rel,
            line,
        )
    elif quality == "floating-branch":
        col.add(
            "HIGH",
            "git-floating-ref",
            "%s %s uses floating ref '%s'; pin a tag or 40-hex commit" % (kind_label, name, ref),
            rel,
            line,
        )
    return quality


def handle_collection(col, d, bundle, rel):
    ident = (d.get("_str") or d.get("name") or d.get("src") or "").strip()
    typ = d.get("type", "").strip().lower()
    version = d.get("version", "").strip()
    source = d.get("source", "").strip()
    line = d["_line"]
    facts = col.facts

    nongalaxy = typ in NONGALAXY_TYPES or (typ != "galaxy" and url_like(ident))
    if nongalaxy:
        base_ident, ref = ident, ""
        if "," in ident:
            base_ident, _, tail = ident.partition(",")
            ref = tail.split(",")[0].strip()
        if version:
            ref = version
        kind = typ if typ in NONGALAXY_TYPES else infer_kind(base_ident)
        if kind == "git":
            quality = check_git_pin(col, "git collection", base_ident, ref, rel, line)
            detail = "git source, %s" % quality + (" ref=%s" % ref if ref else "")
            facts["git_collections"].append(base_ident)
            if quality in ("unpinned", "floating-branch"):
                facts["git_refs"].append(base_ident)
        else:
            detail = "%s source, no registry needed" % kind
        col.entry("NON-GALAXY", "collection", base_ident, detail, ref, rel, line)
        return

    name = ident
    m = INLINE_RE.match(ident)
    if m:
        name = m.group(1)
        if not version:
            version = m.group(2).strip()
    spec = version
    wanted = spec or "*"

    if source and not is_galaxy_source(source):
        col.entry(
            "OTHER-SERVER", "collection", name,
            "server=%s" % describe_source(source), spec, rel, line,
        )
        return

    if parse_spec(spec) is None:
        facts["bad_spec"].append(name)
        col.add(
            "MEDIUM",
            "unparseable-version",
            "collection %s has unparseable version spec '%s'" % (name, spec),
            rel,
            line,
        )

    if name in bundle:
        bver = bundle[name]
        if meets(bver, spec):
            col.entry(
                "BUNDLED", "collection", name,
                "bundle %s satisfies %s" % (bver, wanted), spec, rel, line,
            )
            facts["bundled"].append(name)
            if spec in ("", "*"):
                facts["unpinned"].append(name)
                col.add(
                    "MEDIUM",
                    "unpinned-collection",
                    "collection %s has no version; bundle %s rescues it today, "
                    "it drifts tomorrow" % (name, bver),
                    rel,
                    line,
                )
        else:
            col.entry(
                "GALAXY-ONLY", "collection", name,
                "bundle has %s, wanted %s" % (bver, wanted), spec, rel, line,
            )
            facts["mismatch"].append((name, bver, wanted))
            col.add(
                "CRITICAL",
                "bundle-version-mismatch",
                "collection %s wants %s but the bundle ships %s; needs Galaxy"
                % (name, wanted, bver),
                rel,
                line,
            )
        return

    col.entry(
        "GALAXY-ONLY", "collection", name,
        "wanted %s; not in bundle snapshot" % wanted, spec, rel, line,
    )
    facts["galaxy_only"].append((name, spec))
    col.add(
        "CRITICAL",
        "galaxy-only-collection",
        "collection %s (%s) is not in the bundle snapshot; cannot install without Galaxy"
        % (name, wanted),
        rel,
        line,
    )


def handle_role(col, d, rel):
    line = d["_line"]
    facts = col.facts
    name = d.get("name", "").strip()
    src = d.get("src", "").strip()
    version = d.get("version", "").strip()
    scm = d.get("scm", "").strip()
    if d.get("_str"):
        parts = [p.strip() for p in d["_str"].split(",")]
        src = parts[0]
        if len(parts) > 1 and not version:
            version = parts[1]
        if len(parts) > 2 and not name:
            name = parts[2]
    if not src:
        src = name
    display = name or src

    if scm or url_like(src):
        quality = check_git_pin(col, "git role", display, version, rel, line)
        detail = "role, %s source, %s" % (scm or "git", quality)
        if version:
            detail += " ref=%s" % version
        if quality in ("unpinned", "floating-branch"):
            facts["roles_git_refs"].append(display)
        col.entry("NON-GALAXY", "role", display, detail, version, rel, line)
        return

    col.entry(
        "GALAXY-ONLY", "role", display,
        "role resolves through Galaxy (stored on GitHub, still needs the registry)",
        version, rel, line,
    )
    facts["roles_galaxy"].append(display)
    col.add(
        "CRITICAL",
        "galaxy-only-role",
        "role %s resolves through Galaxy even though it is stored on GitHub" % display,
        rel,
        line,
    )


def discover(path):
    if os.path.isdir(path):
        base = path
        names = [
            "requirements.yml",
            "requirements.yaml",
            os.path.join("collections", "requirements.yml"),
            os.path.join("collections", "requirements.yaml"),
        ]
        reqs, seen = [], set()
        for n in names:
            full = os.path.join(base, n)
            real = os.path.realpath(full)
            if os.path.isfile(full) and real not in seen:
                seen.add(real)
                reqs.append(full)
        if not reqs:
            raise UsageError("no requirements.yml found in %s" % path)
    elif os.path.isfile(path):
        base = os.path.dirname(path) or "."
        reqs = [path]
    else:
        raise UsageError("path not found: %s" % path)
    return base, reqs


def ci_files(base):
    out = []
    for pat in ("*.yml", "*.yaml"):
        out.extend(sorted(glob.glob(os.path.join(base, ".github", "workflows", pat))))
    for n in (".gitlab-ci.yml", "Jenkinsfile", "Makefile"):
        full = os.path.join(base, n)
        if os.path.isfile(full):
            out.append(full)
    out.extend(sorted(glob.glob(os.path.join(base, "*.sh"))))
    return [f for f in out if os.path.isfile(f)]


def scan_ci(files, base):
    hits = []
    for f in files:
        try:
            text = read_text(f)
        except UsageError:
            continue
        logical, buf, start = [], "", 0
        for no, raw in enumerate(text.splitlines(), 1):
            if not buf:
                start = no
            if raw.rstrip().endswith("\\"):
                buf += raw.rstrip()[:-1] + " "
                continue
            logical.append((start, buf + raw))
            buf = ""
        if buf:
            logical.append((start, buf))
        rel = os.path.relpath(f, base)
        for no, line in logical:
            s = line.strip()
            if "ansible-galaxy" not in s or s.startswith("#"):
                continue
            s = re.split(r"\s#", s)[0]
            hits.append(
                {
                    "file": rel,
                    "line": no,
                    "force": bool(FORCE_RE.search(s)),
                    "no_deps": "--no-deps" in s,
                }
            )
    return hits


def parse_cfg(text):
    sections, cur = {}, None
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
            sections.setdefault(cur, {})
            continue
        if cur is None:
            continue
        m = re.match(r"^([^=:]+?)\s*[=:]\s*(.*)$", s)
        if m:
            value = re.split(r"\s[#;]", m.group(2))[0].strip()
            sections[cur][m.group(1).strip().lower()] = (value, no)
    return sections


def analyze_cfg(col, base):
    cfg = os.path.join(base, "ansible.cfg")
    if not os.path.isfile(cfg):
        col.facts["cfg"] = "missing"
        col.add(
            "LOW",
            "default-galaxy-server",
            "no ansible.cfg; ansible-galaxy defaults to galaxy.ansible.com only",
        )
        return
    sections = parse_cfg(read_text(cfg))
    galaxy = sections.get("galaxy", {})
    server_list = galaxy.get("server_list")
    if not server_list or not server_list[0].strip():
        legacy = galaxy.get("server")
        if legacy and hostname(legacy[0]) not in ("", GALAXY_HOST):
            col.add(
                "INFO",
                "private-server-first",
                "default galaxy server is not galaxy.ansible.com",
                "ansible.cfg",
                legacy[1],
            )
            return
        col.facts["cfg"] = "default"
        col.add(
            "LOW",
            "default-galaxy-server",
            "ansible.cfg has no galaxy server_list; default is galaxy.ansible.com only",
            "ansible.cfg",
            None,
        )
        return
    names = [n for n in re.split(r"[,\s]+", server_list[0]) if n]
    line = server_list[1]

    def is_gal(n):
        url = sections.get("galaxy_server." + n, {}).get("url", ("", 0))[0]
        return hostname(url) == GALAXY_HOST

    if not names:
        col.facts["cfg"] = "default"
        col.add(
            "LOW",
            "default-galaxy-server",
            "ansible.cfg server_list is empty; default is galaxy.ansible.com only",
            "ansible.cfg",
            line,
        )
    elif is_gal(names[0]):
        if all(is_gal(n) for n in names):
            col.facts["cfg"] = "only"
            col.add(
                "HIGH",
                "galaxy-only-server",
                "galaxy.ansible.com ('%s') is the only server in server_list" % names[0],
                "ansible.cfg",
                line,
            )
        else:
            col.facts["cfg"] = "first"
            col.add(
                "MEDIUM",
                "galaxy-server-first",
                "galaxy.ansible.com ('%s') is tried first; a 503 there can still fail installs"
                % names[0],
                "ansible.cfg",
                line,
            )
    else:
        col.add(
            "INFO",
            "private-server-first",
            "server '%s' is tried before Galaxy" % names[0],
            "ansible.cfg",
            line,
        )


def build_plan(col, hits):
    f = col.facts
    rules = set(x["rule"] for x in col.findings)
    plan = []

    if f["galaxy_only"]:
        args = " ".join(
            "%s:%s" % (n, s) if s and re.match(r"^v?\d+(\.\d+)*$", s) else n
            for n, s in f["galaxy_only"]
        )
        plan.append(
            "Vendor tarballs for Galaxy-only collections while a Galaxy copy or mirror "
            "is reachable: ansible-galaxy collection download -p vendor/collections %s ; "
            "commit vendor/collections/ and install with ansible-galaxy collection install "
            "-r vendor/collections/requirements.yml --no-deps" % args
        )
    if f["mismatch"]:
        detail = "; ".join(
            "%s (bundle %s, wanted %s)" % (n, b, w) for n, b, w in f["mismatch"]
        )
        plan.append(
            "Relax or vendor exact pins the bundle cannot satisfy: %s. Either loosen the "
            "pin to a range the bundle meets (for example '>=%s') or vendor the exact "
            "tarball into vendor/collections/." % (detail, f["mismatch"][0][1])
        )
    if f["roles_galaxy"]:
        plan.append(
            "Move Galaxy roles (%s) to git sources: '- src: https://github.com/OWNER/REPO.git' "
            "with 'scm: git' and 'version: <tag or 40-hex commit>', or copy them into roles/."
            % ", ".join(f["roles_galaxy"])
        )
    if "git-unpinned" in rules or "git-floating-ref" in rules:
        names = f["git_refs"] + f["roles_git_refs"]
        plan.append(
            "Pin git refs to a vX.Y.Z tag or a 40-hex commit (not a branch, not blank): %s."
            % ", ".join(names)
        )
    if f["git_collections"] and (
        "git-transitive-deps" in rules
    ):
        plan.append(
            "Install git collections with --no-deps and list every dependency from their "
            "galaxy.yml as an explicit entry in requirements.yml (git, vendored, or "
            "bundled), so nothing resolves from Galaxy transitively."
        )
    if "ci-force-upgrade" in rules:
        plan.append(
            "Drop --force/--upgrade from routine CI installs (%s); they bypass the local "
            "bundle and hit Galaxy. Keep them for a deliberate refresh job only."
            % ", ".join("%s:%s" % (h["file"], h["line"]) for h in hits if h["force"])
        )
    if rules & {"galaxy-only-server", "galaxy-server-first", "default-galaxy-server"}:
        plan.append(
            "Put a private mirror first in ansible.cfg: [galaxy] server_list = private, "
            "release_galaxy with a [galaxy_server.private] url; supply credentials through "
            "ANSIBLE_GALAXY_SERVER_PRIVATE_TOKEN, never in the file."
        )
    if f["unpinned"]:
        plan.append(
            "Pin versions for unpinned bundled collections (%s) so results stay "
            "reproducible when the bundle or Galaxy changes." % ", ".join(f["unpinned"])
        )
    if f["bad_spec"]:
        plan.append(
            "Fix unparseable version specs for: %s." % ", ".join(f["bad_spec"])
        )
    if f["bundled"]:
        plan.append(
            "For BUNDLED names (%s) the ansible 15.1.0 PyPI package ships them offline: "
            "pip install ansible==15.1.0 in the image or venv, and keep versions inside "
            "what it ships." % ", ".join(f["bundled"])
        )
    plan.append(
        "Cache collections/ and roles/ in CI keyed on a hash of the requirements files "
        "(for GitHub Actions: key: galaxy-${{ hashFiles('**/requirements.yml') }}), so "
        "a registry outage does not break builds that already resolved."
    )
    return plan


def analyze(path, bundle_file=None, installed_file=None, strict=False):
    bundle = dict(BUNDLED_15_1_0)
    if bundle_file:
        bundle.update(load_bundle(bundle_file))
    if installed_file:
        bundle.update(load_installed(installed_file))

    base, req_files = discover(path)
    col = Collector()
    for rf in req_files:
        rel = os.path.relpath(rf, base)
        parsed = parse_requirements(read_text(rf))
        for d in parsed["collections"]:
            handle_collection(col, d, bundle, rel)
        for d in parsed["roles"]:
            handle_role(col, d, rel)

    hits = scan_ci(ci_files(base), base)
    for h in hits:
        if h["force"]:
            col.facts["ci_force"].append(h)
            col.add(
                "HIGH",
                "ci-force-upgrade",
                "ansible-galaxy with --force/--upgrade bypasses the local bundle and hits Galaxy",
                h["file"],
                h["line"],
            )
    if col.facts["git_collections"]:
        if hits:
            if not any(h["no_deps"] for h in hits):
                col.add(
                    "HIGH",
                    "git-transitive-deps",
                    "git collections are installed without --no-deps; their dependencies "
                    "resolve from Galaxy",
                    hits[0]["file"],
                    hits[0]["line"],
                )
        else:
            col.add(
                "MEDIUM",
                "git-transitive-deps",
                "git collections present but no CI install line found; make sure installs "
                "use --no-deps, since dependencies of git collections resolve from Galaxy",
            )
    analyze_cfg(col, base)

    findings = sorted(col.findings, key=lambda x: SEV_ORDER.index(x["severity"]))
    counts = dict((s.lower(), 0) for s in SEV_ORDER)
    for fd in findings:
        counts[fd["severity"].lower()] += 1
    real = counts["critical"] + counts["high"] + counts["medium"] + counts["low"]
    blocked = counts["critical"] + counts["high"] > 0 or (strict and real > 0)
    if blocked:
        verdict_line = "BLOCK: %d critical, %d high, %d medium, %d low" % (
            counts["critical"], counts["high"], counts["medium"], counts["low"],
        )
    else:
        verdict_line = "CLEAN: no Galaxy single point of failure found"
    return {
        "path": path,
        "entries": col.entries,
        "findings": findings,
        "counts": counts,
        "verdict": "BLOCK" if blocked else "CLEAN",
        "verdict_line": verdict_line,
        "plan": build_plan(col, hits),
        "has_findings": real > 0,
        "exit_code": 1 if blocked else 0,
    }


# --------------------------------------------------------------------------
# output


def where(file, line):
    if not file:
        return ""
    return " (%s:%s)" % (file, line) if line else " (%s)" % file


def render_text(report, mode, quiet):
    if quiet:
        return [report["verdict_line"]]
    out = ["galaxyfallback: %s" % report["path"]]
    for e in report["entries"]:
        out.append(
            "%s %s %s%s" % (e["status"], e["name"], e["detail"], where(e["file"], e["line"]))
        )
    if report["findings"]:
        out.append("")
        for fd in report["findings"]:
            out.append(
                "%s %s %s%s"
                % (fd["severity"], fd["rule"], fd["message"], where(fd["file"], fd["line"]))
            )
    out.append("")
    out.append(report["verdict_line"])
    if mode == "plan" or report["has_findings"]:
        out.append("")
        out.append("== FALLBACK PLAN ==" if mode == "plan" else "Fallback plan:")
        for i, step in enumerate(report["plan"], 1):
            out.append("%d. %s" % (i, step))
    return out


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("path", nargs="?", default=".", metavar="PATH")
    common.add_argument("--json", action="store_true", help="machine readable output")
    common.add_argument("--quiet", action="store_true", help="only print the verdict line")
    common.add_argument("--strict", action="store_true", help="fail on MEDIUM and LOW too")
    common.add_argument("--bundle", metavar="FILE", help="JSON object name->version")
    common.add_argument("--installed", metavar="FILE",
                        help="ansible-galaxy collection list --format json output")
    parser = argparse.ArgumentParser(
        prog="galaxyfallback",
        description="Audit an Ansible project for Ansible Galaxy single point of failure.",
    )
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("scan", parents=[common], help="audit requirements and CI")
    sub.add_parser("plan", parents=[common], help="print the fallback plan")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_usage(sys.stderr)
        return 2
    try:
        report = analyze(args.path, args.bundle, args.installed, args.strict)
    except UsageError as exc:
        sys.stderr.write("galaxyfallback: error: %s\n" % exc)
        return 2
    if args.json:
        payload = {
            "path": report["path"],
            "entries": report["entries"],
            "findings": report["findings"],
            "counts": report["counts"],
            "verdict": report["verdict"],
            "verdict_line": report["verdict_line"],
            "plan": report["plan"] if (args.cmd == "plan" or report["has_findings"]) else [],
            "exit_code": report["exit_code"],
        }
        print(json.dumps(payload, indent=2, sort_keys=False))
    else:
        print("\n".join(render_text(report, args.cmd, args.quiet)))
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
