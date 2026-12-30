#!/usr/bin/env python3
"""Tests for galaxyfallback. Stdlib unittest only."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import galaxyfallback as gf  # noqa: E402

SCRIPT = os.path.join(ROOT, "galaxyfallback.py")
BROKEN = os.path.join(ROOT, "fixtures", "broken")
CLEAN = os.path.join(ROOT, "fixtures", "clean")

BASE_REQ = 'collections:\n  - name: community.general\n    version: ">=12.0.0"\n'
GIT_COL_TAG = (
    "collections:\n"
    "  - name: https://github.com/example/ex.git\n"
    "    type: git\n"
    "    version: v1.2.0\n"
)
CFG_ONLY = (
    "[galaxy]\nserver_list = release_galaxy\n\n"
    "[galaxy_server.release_galaxy]\nurl = https://galaxy.ansible.com/\n"
)
CFG_FIRST = (
    "[galaxy]\nserver_list = release_galaxy, mirror\n\n"
    "[galaxy_server.release_galaxy]\nurl = https://galaxy.ansible.com/\n\n"
    "[galaxy_server.mirror]\nurl = https://hub.example.com/api/\n"
)
CFG_PRIVATE = (
    "[galaxy]\nserver_list = mirror, release_galaxy\n\n"
    "[galaxy_server.mirror]\nurl = https://hub.example.com/api/\n\n"
    "[galaxy_server.release_galaxy]\nurl = https://galaxy.ansible.com/\n"
)
SERVER_RULES = {"galaxy-only-server", "galaxy-server-first", "default-galaxy-server"}


def cli(*args):
    return subprocess.run(
        [sys.executable, SCRIPT] + list(args),
        capture_output=True,
        text=True,
        timeout=60,
    )


class Base(unittest.TestCase):
    def tmp(self):
        d = tempfile.mkdtemp(prefix="gf_test_")
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def project(self, req, cfg=None, workflow=None):
        d = self.tmp()
        self.write(os.path.join(d, "requirements.yml"), req)
        if cfg is not None:
            self.write(os.path.join(d, "ansible.cfg"), cfg)
        if workflow is not None:
            self.write(os.path.join(d, ".github", "workflows", "deploy.yml"), workflow)
        return d

    def scan(self, req, cfg=None, workflow=None, **kw):
        return gf.analyze(self.project(req, cfg, workflow), **kw)

    @staticmethod
    def hits(report, rule):
        return [f for f in report["findings"] if f["rule"] == rule]

    @staticmethod
    def rules(report):
        return {f["rule"] for f in report["findings"]}

    @staticmethod
    def entry(report, name):
        for e in report["entries"]:
            if e["name"] == name:
                return e
        return None


class MeetsTests(unittest.TestCase):
    def test_star_matches_anything(self):
        self.assertTrue(gf.meets("1.2.3", "*"))

    def test_empty_spec_matches_anything(self):
        self.assertTrue(gf.meets("1.2.3", ""))

    def test_exact_match(self):
        self.assertTrue(gf.meets("1.2.3", "1.2.3"))

    def test_exact_mismatch(self):
        self.assertFalse(gf.meets("1.2.4", "1.2.3"))

    def test_greater_equal(self):
        self.assertTrue(gf.meets("2.0.0", ">=1.0.0"))
        self.assertTrue(gf.meets("1.0.0", ">=1.0.0"))
        self.assertFalse(gf.meets("0.9.9", ">=1.0.0"))

    def test_less_equal(self):
        self.assertTrue(gf.meets("1.0.0", "<=1.0.0"))
        self.assertFalse(gf.meets("1.0.1", "<=1.0.0"))

    def test_greater(self):
        self.assertTrue(gf.meets("1.0.1", ">1.0.0"))
        self.assertFalse(gf.meets("1.0.0", ">1.0.0"))

    def test_less(self):
        self.assertTrue(gf.meets("0.9.0", "<1.0.0"))
        self.assertFalse(gf.meets("1.0.0", "<1.0.0"))

    def test_not_equal(self):
        self.assertTrue(gf.meets("1.0.1", "!=1.0.0"))
        self.assertFalse(gf.meets("1.0.0", "!=1.0.0"))

    def test_double_equal(self):
        self.assertTrue(gf.meets("1.0.0", "==1.0.0"))
        self.assertFalse(gf.meets("1.0.1", "==1.0.0"))

    def test_comma_range(self):
        self.assertTrue(gf.meets("1.5.0", ">=1.0.0,<2.0.0"))
        self.assertFalse(gf.meets("2.0.0", ">=1.0.0,<2.0.0"))
        self.assertFalse(gf.meets("0.9.0", ">=1.0.0,<2.0.0"))

    def test_compatible_release_two_parts(self):
        self.assertTrue(gf.meets("1.2.0", "~=1.2"))
        self.assertTrue(gf.meets("1.9.5", "~=1.2"))
        self.assertFalse(gf.meets("2.0.0", "~=1.2"))
        self.assertFalse(gf.meets("1.1.9", "~=1.2"))

    def test_compatible_release_three_parts(self):
        self.assertTrue(gf.meets("1.2.9", "~=1.2.3"))
        self.assertFalse(gf.meets("1.3.0", "~=1.2.3"))
        self.assertFalse(gf.meets("1.2.2", "~=1.2.3"))

    def test_zero_padding_equal(self):
        self.assertTrue(gf.meets("1.2", "1.2.0"))
        self.assertTrue(gf.meets("1.2.0", "1.2"))
        self.assertTrue(gf.meets("1.2.0", ">=1.2"))

    def test_unparseable_spec_false(self):
        self.assertFalse(gf.meets("1.0.0", "not-a-version"))
        self.assertFalse(gf.meets("1.0.0", ">=1.0,"))
        self.assertFalse(gf.meets("1.0.0", "~=1"))

    def test_unparseable_version_false(self):
        self.assertFalse(gf.meets("garbage", ">=1.0.0"))


class ParserTests(unittest.TestCase):
    def test_collections_and_roles_maps(self):
        text = (
            "collections:\n"
            "  - name: a.b\n"
            "    version: 1.0.0\n"
            "roles:\n"
            "  - src: owner.role\n"
            "    version: v2.0.0\n"
        )
        p = gf.parse_requirements(text)
        self.assertEqual(len(p["collections"]), 1)
        self.assertEqual(p["collections"][0]["name"], "a.b")
        self.assertEqual(p["collections"][0]["version"], "1.0.0")
        self.assertEqual(len(p["roles"]), 1)
        self.assertEqual(p["roles"][0]["src"], "owner.role")
        self.assertEqual(p["roles"][0]["version"], "v2.0.0")

    def test_string_entries(self):
        p = gf.parse_requirements("collections:\n  - community.general\nroles:\n  - geerlingguy.docker\n")
        self.assertEqual(p["collections"][0]["_str"], "community.general")
        self.assertEqual(p["roles"][0]["_str"], "geerlingguy.docker")

    def test_inline_name_version_entry(self):
        p = gf.parse_requirements("collections:\n  - ansible.posix:>=2.0.0\n")
        self.assertEqual(p["collections"][0]["_str"], "ansible.posix:>=2.0.0")

    def test_quoted_values(self):
        text = (
            "collections:\n"
            "  - name: 'a.b'\n"
            '    version: ">=1.0.0"\n'
        )
        item = gf.parse_requirements(text)["collections"][0]
        self.assertEqual(item["name"], "a.b")
        self.assertEqual(item["version"], ">=1.0.0")

    def test_comments_ignored(self):
        text = (
            "# header\n"
            "collections:  # top\n"
            "  # full line comment\n"
            "  - name: a.b  # inline\n"
            '    version: "1.0.0" # note\n'
        )
        p = gf.parse_requirements(text)
        self.assertEqual(len(p["collections"]), 1)
        self.assertEqual(p["collections"][0]["name"], "a.b")
        self.assertEqual(p["collections"][0]["version"], "1.0.0")

    def test_bare_top_level_list_is_roles(self):
        text = "- geerlingguy.docker\n- src: https://github.com/o/r.git\n  version: v1.0.0\n"
        p = gf.parse_requirements(text)
        self.assertEqual(p["collections"], [])
        self.assertEqual(len(p["roles"]), 2)
        self.assertEqual(p["roles"][0]["_str"], "geerlingguy.docker")
        self.assertEqual(p["roles"][1]["version"], "v1.0.0")

    def test_line_numbers_preserved(self):
        text = "---\n# c\ncollections:\n  - name: a.b\n\n  - name: c.d\n"
        items = gf.parse_requirements(text)["collections"]
        self.assertEqual([i["_line"] for i in items], [4, 6])

    def test_unknown_section_ignored(self):
        p = gf.parse_requirements("other:\n  - x\ncollections:\n  - name: a.b\n")
        self.assertEqual(len(p["collections"]), 1)
        self.assertEqual(p["roles"], [])

    def test_flow_map_entry(self):
        p = gf.parse_requirements("collections:\n  - {name: a.b, version: '1.0.0'}\n")
        self.assertEqual(p["collections"][0]["name"], "a.b")
        self.assertEqual(p["collections"][0]["version"], "1.0.0")


class ClassificationTests(Base):
    def test_bundled_satisfied(self):
        r = self.scan(BASE_REQ)
        self.assertEqual(self.entry(r, "community.general")["status"], "BUNDLED")
        self.assertEqual(r["counts"]["critical"], 0)

    def test_bundle_version_mismatch_critical(self):
        req = 'collections:\n  - name: ansible.posix\n    version: "1.5.4"\n'
        r = self.scan(req)
        hits = self.hits(r, "bundle-version-mismatch")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "CRITICAL")
        self.assertEqual(self.entry(r, "ansible.posix")["status"], "GALAXY-ONLY")

    def test_galaxy_only_collection_critical(self):
        r = self.scan("collections:\n  - name: awx.awx\n")
        hits = self.hits(r, "galaxy-only-collection")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "CRITICAL")

    def test_galaxy_only_role_critical(self):
        r = self.scan("roles:\n  - src: geerlingguy.docker\n")
        hits = self.hits(r, "galaxy-only-role")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "CRITICAL")

    def test_git_pinned_tag_clean(self):
        r = self.scan(GIT_COL_TAG)
        self.assertEqual(self.entry(r, "https://github.com/example/ex.git")["status"], "NON-GALAXY")
        self.assertNotIn("git-unpinned", self.rules(r))
        self.assertNotIn("git-floating-ref", self.rules(r))
        self.assertEqual(r["counts"]["critical"], 0)

    def test_git_pinned_40_hex_clean(self):
        req = (
            "collections:\n"
            "  - name: https://github.com/example/ex.git\n"
            "    type: git\n"
            "    version: %s\n" % ("a" * 40)
        )
        r = self.scan(req)
        self.assertNotIn("git-unpinned", self.rules(r))
        self.assertNotIn("git-floating-ref", self.rules(r))

    def test_git_floating_branch_high(self):
        req = (
            "collections:\n"
            "  - name: https://github.com/example/ex.git\n"
            "    type: git\n"
            "    version: main\n"
        )
        r = self.scan(req)
        hits = self.hits(r, "git-floating-ref")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "HIGH")

    def test_git_unpinned_high(self):
        req = (
            "collections:\n"
            "  - name: https://github.com/example/ex.git\n"
            "    type: git\n"
        )
        r = self.scan(req)
        hits = self.hits(r, "git-unpinned")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "HIGH")

    def test_role_git_pinned_clean(self):
        req = (
            "roles:\n"
            "  - src: https://github.com/o/r.git\n"
            "    version: v7.4.0\n"
        )
        r = self.scan(req)
        self.assertNotIn("git-unpinned", self.rules(r))
        self.assertNotIn("git-floating-ref", self.rules(r))
        self.assertNotIn("galaxy-only-role", self.rules(r))
        self.assertEqual(self.entry(r, "https://github.com/o/r.git")["status"], "NON-GALAXY")

    def test_role_git_unpinned_high(self):
        r = self.scan("roles:\n  - src: https://github.com/o/r.git\n")
        hits = self.hits(r, "git-unpinned")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "HIGH")
        self.assertIn("git role", hits[0]["message"])

    def test_other_server_source_ok(self):
        req = (
            "collections:\n"
            "  - name: foo.bar\n"
            "    source: https://hub.example.com/api/\n"
        )
        r = self.scan(req)
        self.assertEqual(self.entry(r, "foo.bar")["status"], "OTHER-SERVER")
        self.assertEqual(r["counts"]["critical"], 0)
        self.assertNotIn("galaxy-only-collection", self.rules(r))

    def test_unpinned_bundled_medium(self):
        r = self.scan("collections:\n  - name: community.general\n")
        hits = self.hits(r, "unpinned-collection")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "MEDIUM")
        self.assertEqual(self.entry(r, "community.general")["status"], "BUNDLED")

    def test_inline_name_version_bundled(self):
        r = self.scan("collections:\n  - ansible.posix:>=2.0.0\n")
        self.assertEqual(self.entry(r, "ansible.posix")["status"], "BUNDLED")

    def test_finding_carries_file_and_line(self):
        r = self.scan("collections:\n  - name: community.general\n    version: '>=12'\n  - name: awx.awx\n")
        hit = self.hits(r, "galaxy-only-collection")[0]
        self.assertEqual(hit["file"], "requirements.yml")
        self.assertEqual(hit["line"], 4)


class CrossFileTests(Base):
    def test_ci_force_high(self):
        wf = "steps:\n  - run: ansible-galaxy collection install -r requirements.yml --force\n"
        r = self.scan(BASE_REQ, workflow=wf)
        hits = self.hits(r, "ci-force-upgrade")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "HIGH")

    def test_ci_upgrade_high(self):
        wf = "steps:\n  - run: ansible-galaxy collection install -r requirements.yml --upgrade\n"
        r = self.scan(BASE_REQ, workflow=wf)
        hits = self.hits(r, "ci-force-upgrade")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "HIGH")

    def test_ci_without_force_no_finding(self):
        wf = "steps:\n  - run: ansible-galaxy collection install -r requirements.yml\n"
        r = self.scan(BASE_REQ, workflow=wf)
        self.assertNotIn("ci-force-upgrade", self.rules(r))

    def test_git_collections_without_no_deps_high(self):
        wf = "steps:\n  - run: ansible-galaxy collection install -r requirements.yml\n"
        r = self.scan(GIT_COL_TAG, workflow=wf)
        hits = self.hits(r, "git-transitive-deps")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "HIGH")

    def test_git_collections_with_no_deps_no_finding(self):
        wf = "steps:\n  - run: ansible-galaxy collection install -r requirements.yml --no-deps\n"
        r = self.scan(GIT_COL_TAG, workflow=wf)
        self.assertNotIn("git-transitive-deps", self.rules(r))

    def test_cfg_galaxy_only_high(self):
        r = self.scan(BASE_REQ, cfg=CFG_ONLY)
        hits = self.hits(r, "galaxy-only-server")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "HIGH")
        self.assertEqual(hits[0]["file"], "ansible.cfg")

    def test_cfg_galaxy_first_with_fallback_medium(self):
        r = self.scan(BASE_REQ, cfg=CFG_FIRST)
        hits = self.hits(r, "galaxy-server-first")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "MEDIUM")
        self.assertNotIn("galaxy-only-server", self.rules(r))

    def test_cfg_private_first_no_high_or_medium_server_finding(self):
        r = self.scan(BASE_REQ, cfg=CFG_PRIVATE)
        self.assertEqual(self.rules(r) & SERVER_RULES, set())
        info = self.hits(r, "private-server-first")
        self.assertEqual(len(info), 1)
        self.assertEqual(info[0]["severity"], "INFO")

    def test_no_ansible_cfg_low(self):
        r = self.scan(BASE_REQ)
        hits = self.hits(r, "default-galaxy-server")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "LOW")

    def test_findings_sorted_by_severity(self):
        r = self.scan("collections:\n  - name: awx.awx\n")
        order = [gf.SEV_ORDER.index(f["severity"]) for f in r["findings"]]
        self.assertEqual(order, sorted(order))


class BundleMergeTests(Base):
    def test_bundle_file_adds_collection(self):
        req = 'collections:\n  - name: awx.awx\n    version: ">=1.0.0"\n'
        d = self.project(req, cfg=CFG_PRIVATE)
        b = self.write(os.path.join(self.tmp(), "bundle.json"), json.dumps({"awx.awx": "1.5.0"}))
        before = gf.analyze(d)
        after = gf.analyze(d, bundle_file=b)
        self.assertEqual(self.entry(before, "awx.awx")["status"], "GALAXY-ONLY")
        self.assertEqual(self.entry(after, "awx.awx")["status"], "BUNDLED")

    def test_installed_file_shape(self):
        req = 'collections:\n  - name: awx.awx\n    version: ">=2.0.0"\n'
        d = self.project(req)
        data = {"/usr/lib/ansible/collections": {"awx.awx": {"version": "2.1.0"}}}
        inst = self.write(os.path.join(self.tmp(), "installed.json"), json.dumps(data))
        r = gf.analyze(d, installed_file=inst)
        self.assertEqual(self.entry(r, "awx.awx")["status"], "BUNDLED")

    def test_installed_overrides_bundle(self):
        req = 'collections:\n  - name: community.general\n    version: ">=99.0.0"\n'
        d = self.project(req)
        data = {"/p": {"community.general": {"version": "99.1.0"}}}
        inst = self.write(os.path.join(self.tmp(), "installed.json"), json.dumps(data))
        r = gf.analyze(d, installed_file=inst)
        self.assertEqual(self.entry(r, "community.general")["status"], "BUNDLED")

    def test_bad_bundle_json_exit_2(self):
        d = self.project(BASE_REQ)
        b = self.write(os.path.join(self.tmp(), "bundle.json"), "{not json")
        p = cli("scan", d, "--bundle", b)
        self.assertEqual(p.returncode, 2)
        self.assertIn("not valid JSON", p.stderr)

    def test_bad_installed_json_exit_2(self):
        d = self.project(BASE_REQ)
        b = self.write(os.path.join(self.tmp(), "installed.json"), "[1, 2]")
        p = cli("scan", d, "--installed", b)
        self.assertEqual(p.returncode, 2)

    def test_missing_bundle_file_exit_2(self):
        d = self.project(BASE_REQ)
        p = cli("scan", d, "--bundle", os.path.join(d, "nope.json"))
        self.assertEqual(p.returncode, 2)


class CliTests(Base):
    def test_broken_fixture_blocks(self):
        p = cli("scan", BROKEN)
        self.assertEqual(p.returncode, 1)
        self.assertIn("BLOCK", p.stdout)

    def test_clean_fixture_clean(self):
        p = cli("scan", CLEAN)
        self.assertEqual(p.returncode, 0)
        self.assertIn("CLEAN", p.stdout)

    def test_json_output(self):
        p = cli("scan", BROKEN, "--json")
        self.assertEqual(p.returncode, 1)
        data = json.loads(p.stdout)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertIn("counts", data)
        self.assertIsInstance(data["findings"], list)
        self.assertGreater(len(data["findings"]), 0)
        self.assertEqual(data["exit_code"], 1)

    def test_quiet_prints_only_verdict(self):
        p = cli("scan", BROKEN, "--quiet")
        lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("BLOCK"))

    def test_strict_fails_clean_fixture(self):
        p = cli("scan", CLEAN, "--strict")
        self.assertEqual(p.returncode, 1)
        self.assertIn("BLOCK", p.stdout)

    def test_missing_requirements_exit_2(self):
        p = cli("scan", self.tmp())
        self.assertEqual(p.returncode, 2)
        self.assertIn("no requirements.yml", p.stderr)

    def test_missing_path_exit_2(self):
        p = cli("scan", os.path.join(self.tmp(), "does-not-exist"))
        self.assertEqual(p.returncode, 2)

    def test_no_subcommand_exit_2(self):
        p = cli()
        self.assertEqual(p.returncode, 2)

    def test_plan_mode_prints_fallback_plan(self):
        p = cli("plan", BROKEN)
        self.assertIn("fallback plan", p.stdout.lower())
        self.assertRegex(p.stdout, r"(?m)^1\. ")

    def test_scan_with_findings_prints_plan(self):
        p = cli("scan", BROKEN)
        self.assertIn("Fallback plan:", p.stdout)


class SecretTests(Base):
    TOKEN = "SUPERSECRETTOKEN123"

    def cfg(self):
        return (
            "[galaxy]\nserver_list = private, release_galaxy\n\n"
            "[galaxy_server.private]\n"
            "url = https://hub.example.com/api/\n"
            "token = %s\n\n"
            "[galaxy_server.release_galaxy]\nurl = https://galaxy.ansible.com/\n" % self.TOKEN
        )

    def test_token_not_in_text_output(self):
        d = self.project(BASE_REQ, cfg=self.cfg())
        p = cli("scan", d)
        self.assertNotIn(self.TOKEN, p.stdout)
        self.assertNotIn(self.TOKEN, p.stderr)

    def test_token_not_in_json_output(self):
        d = self.project(BASE_REQ, cfg=self.cfg())
        p = cli("scan", d, "--json")
        self.assertNotIn(self.TOKEN, p.stdout)
        self.assertNotIn(self.TOKEN, p.stderr)

    def test_token_not_in_plan_output(self):
        d = self.project(BASE_REQ, cfg=self.cfg())
        p = cli("plan", d)
        self.assertNotIn(self.TOKEN, p.stdout)


if __name__ == "__main__":
    unittest.main()
