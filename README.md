# galaxyfallback

Ansible Galaxy went offline on Dec 26, 2026. 53% of public requirements files could not install. This tells you if yours is one of them, and prints the fallback plan.

## The problem

Galaxy has been offline since Dec 26, 2026 at 16:25 UTC. A security incident was confirmed on Dec 28. Per StepSecurity, the attack began Dec 7 through code execution on the import worker, and the attacker obtained AWS keys, admin credentials and GitHub OAuth tokens. StepSecurity checked 1,026 collection versions published Dec 7 to Dec 26 and found no malicious change. That is explicitly not an all-clear.

Source: https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure

Reptilehaus audited public requirements files on Dec 28:

- 836 public `requirements.yml` files checked
- 443 (53%) cannot install without Galaxy
- 354 (42%) install offline through the ansible 15.1.0 PyPI bundle (92 collections)
- 39 (5%) avoid Galaxy entirely
- `--force` and `--upgrade` bypass the bundle and go back to Galaxy
- git collections resolve their dependencies from Galaxy unless you pass `--no-deps`

Source: https://reptile.haus/journal/ansible-galaxy-outage-requirements-yml-fallback-audit-2026/

The only prior tool is a short inline script in that article. It needs PyYAML plus ansible-core, does not compute a transitive closure, does not look at `ansible.cfg` or CI files, and does not give you a plan. galaxyfallback does the per-project check across all of those and prints what to change.

## What it checks

Each requirements entry gets one classification:

- `BUNDLED`: the ansible 15.1.0 bundle ships a version that satisfies your spec
- `GALAXY-ONLY`: not in the bundle, or the bundle version does not meet your pin
- `NON-GALAXY`: git, url, file, dir or subdirs source, or a role fetched from a git URL
- `OTHER-SERVER`: the entry names a server other than galaxy.ansible.com

Findings, by severity:

- CRITICAL: `galaxy-only-collection`, `bundle-version-mismatch`, `galaxy-only-role` (roles stored on GitHub still resolve through Galaxy)
- HIGH: `git-unpinned`, `git-floating-ref` (branch or blank ref instead of a tag or 40-hex commit), `ci-force-upgrade`, `git-transitive-deps`, `galaxy-only-server`
- MEDIUM: `unpinned-collection` (bundled today, drifts tomorrow), `unparseable-version`, `galaxy-server-first`
- LOW: `default-galaxy-server`
- INFO: `private-server-first`

Cross-file rules:

- `requirements.yml` and `collections/requirements.yml` against the CI files (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`, `Makefile`, `*.sh`): `--force` or `--upgrade` on an `ansible-galaxy` line, and git collections installed without `--no-deps`
- `ansible.cfg` `server_list`: Galaxy as the only server, Galaxy tried first, or a private mirror first

### Honest limits

- The bundled snapshot is partial. Only 5 of the 92 collections in the ansible 15.1.0 package are verified in the script. Anything else reads as `GALAXY-ONLY` until you extend the snapshot with `--bundle FILE` (JSON object, name to version) or `--installed FILE` (output of `ansible-galaxy collection list --format json`). Merge order: built-in snapshot, then `--bundle`, then `--installed`.
- The requirements parser handles a YAML subset (block and flow-style list items, plain and quoted scalars, comments). It is not a full YAML parser.
- It never prints tokens.
- It makes no network calls. Output is deterministic.

## Demo

```
python3 galaxyfallback.py scan fixtures/broken
```

Exit code 1:

```
galaxyfallback: fixtures/broken
BUNDLED community.general bundle 14.1.0 satisfies >=12.0.0 (requirements.yml:2)
GALAXY-ONLY ansible.posix bundle has 2.2.2, wanted 1.5.4 (requirements.yml:4)
GALAXY-ONLY awx.awx wanted *; not in bundle snapshot (requirements.yml:6)
NON-GALAXY https://github.com/ansible-collections/community.docker.git git source, unpinned (requirements.yml:7)
NON-GALAXY https://github.com/example/example.collection.git git source, floating-branch ref=main (requirements.yml:9)
GALAXY-ONLY geerlingguy.docker role resolves through Galaxy (stored on GitHub, still needs the registry) (requirements.yml:12)
NON-GALAXY https://github.com/geerlingguy/ansible-role-docker.git role, git source, pinned-tag ref=v7.4.0 (requirements.yml:13)

CRITICAL bundle-version-mismatch collection ansible.posix wants 1.5.4 but the bundle ships 2.2.2; needs Galaxy (requirements.yml:4)
CRITICAL galaxy-only-collection collection awx.awx (*) is not in the bundle snapshot; cannot install without Galaxy (requirements.yml:6)
CRITICAL galaxy-only-role role geerlingguy.docker resolves through Galaxy even though it is stored on GitHub (requirements.yml:12)
HIGH git-unpinned git collection https://github.com/ansible-collections/community.docker.git has no ref; install takes the default branch (requirements.yml:7)
HIGH git-floating-ref git collection https://github.com/example/example.collection.git uses floating ref 'main'; pin a tag or 40-hex commit (requirements.yml:9)
HIGH ci-force-upgrade ansible-galaxy with --force/--upgrade bypasses the local bundle and hits Galaxy (.github/workflows/deploy.yml:6)
HIGH git-transitive-deps git collections are installed without --no-deps; their dependencies resolve from Galaxy (.github/workflows/deploy.yml:6)
MEDIUM galaxy-server-first galaxy.ansible.com ('release_galaxy') is tried first; a 503 there can still fail installs (ansible.cfg:2)

BLOCK: 3 critical, 4 high, 1 medium, 0 low

Fallback plan:
1. Vendor tarballs for Galaxy-only collections while a Galaxy copy or mirror is reachable: ansible-galaxy collection download -p vendor/collections awx.awx ; commit vendor/collections/ and install with ansible-galaxy collection install -r vendor/collections/requirements.yml --no-deps
2. Relax or vendor exact pins the bundle cannot satisfy: ansible.posix (bundle 2.2.2, wanted 1.5.4). Either loosen the pin to a range the bundle meets (for example '>=2.2.2') or vendor the exact tarball into vendor/collections/.
3. Move Galaxy roles (geerlingguy.docker) to git sources: '- src: https://github.com/OWNER/REPO.git' with 'scm: git' and 'version: <tag or 40-hex commit>', or copy them into roles/.
4. Pin git refs to a vX.Y.Z tag or a 40-hex commit (not a branch, not blank): https://github.com/ansible-collections/community.docker.git, https://github.com/example/example.collection.git.
5. Install git collections with --no-deps and list every dependency from their galaxy.yml as an explicit entry in requirements.yml (git, vendored, or bundled), so nothing resolves from Galaxy transitively.
6. Drop --force/--upgrade from routine CI installs (.github/workflows/deploy.yml:6); they bypass the local bundle and hit Galaxy. Keep them for a deliberate refresh job only.
7. Put a private mirror first in ansible.cfg: [galaxy] server_list = private, release_galaxy with a [galaxy_server.private] url; supply credentials through ANSIBLE_GALAXY_SERVER_PRIVATE_TOKEN, never in the file.
8. For BUNDLED names (community.general) the ansible 15.1.0 PyPI package ships them offline: pip install ansible==15.1.0 in the image or venv, and keep versions inside what it ships.
9. Cache collections/ and roles/ in CI keyed on a hash of the requirements files (for GitHub Actions: key: galaxy-${{ hashFiles('**/requirements.yml') }}), so a registry outage does not break builds that already resolved.
```

```
python3 galaxyfallback.py scan fixtures/clean
```

Exit code 0:

```
galaxyfallback: fixtures/clean
BUNDLED community.general bundle 14.1.0 satisfies >=12.0.0 (requirements.yml:2)
NON-GALAXY https://github.com/example/example.collection.git git source, pinned-tag ref=v1.2.0 (requirements.yml:4)
NON-GALAXY https://github.com/geerlingguy/ansible-role-docker.git role, git source, pinned-tag ref=v7.4.0 (requirements.yml:7)

LOW default-galaxy-server no ansible.cfg; ansible-galaxy defaults to galaxy.ansible.com only

CLEAN: no Galaxy single point of failure found

Fallback plan:
1. Put a private mirror first in ansible.cfg: [galaxy] server_list = private, release_galaxy with a [galaxy_server.private] url; supply credentials through ANSIBLE_GALAXY_SERVER_PRIVATE_TOKEN, never in the file.
2. For BUNDLED names (community.general) the ansible 15.1.0 PyPI package ships them offline: pip install ansible==15.1.0 in the image or venv, and keep versions inside what it ships.
3. Cache collections/ and roles/ in CI keyed on a hash of the requirements files (for GitHub Actions: key: galaxy-${{ hashFiles('**/requirements.yml') }}), so a registry outage does not break builds that already resolved.
```

## Usage

```
python3 galaxyfallback.py scan [PATH] [--json] [--quiet] [--strict] [--bundle FILE] [--installed FILE]
python3 galaxyfallback.py plan [PATH] [--json]
```

- `scan` audits requirements, CI files and `ansible.cfg`, prints the verdict, and prints the fallback plan when there are findings.
- `plan` always prints the full fallback plan.
- `PATH` is a project directory or a single requirements file. It defaults to the current directory.
- `--json` prints machine readable output.
- `--quiet` prints only the verdict line.
- `--strict` also fails on MEDIUM and LOW findings.
- `--bundle FILE` extends the bundled snapshot from a JSON object of name to version.
- `--installed FILE` extends it from `ansible-galaxy collection list --format json` output.

`plan` accepts the same options as `scan`.

Exit codes:

- 0: clean
- 1: findings at or above the threshold (CRITICAL or HIGH, or any non-INFO finding with `--strict`)
- 2: usage or parse error

## Install

```
git clone https://github.com/trinathone/galaxyfallback
cd galaxyfallback
python3 galaxyfallback.py scan .
```

Standard library only. Python 3.9 or newer. Nothing to pip install.

## Tests

```
python3 -m unittest discover -s tests
```

68 tests.

## License

MIT
