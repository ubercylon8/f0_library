# Security tests for ProjectAchilles

This repository holds an organization's own security tests for [ProjectAchilles](https://github.com/projectachilles/ProjectAchilles). Each test is a Go program mapped to MITRE ATT&CK that runs on an endpoint, tries a technique, and reports with its exit code whether the endpoint stopped it. ProjectAchilles syncs this repository, builds and signs the tests, runs them on your agents and scores the results.

It starts as a copy of the ProjectAchilles test library template: the shared test kit, two sample tests, a script to start new tests, and a CI workflow that checks every push with the console's own rules.

Writing a test: read [AGENTS.md](AGENTS.md), the authoring contract (for people and for AI assistants).

## Connect it to ProjectAchilles

The console reads this repository in one of two setups. Settings are environment variables on the ProjectAchilles backend; restart the backend after changing them, then click **Sync** on the **Tests** page.

**1. This repository replaces the default library.** The console reads only your tests.

```bash
TESTS_REPO_URL=https://git.example.com/example-org/achilles-tests.git
TESTS_REPO_BRANCH=main
TESTS_REPO_TOKEN=<token>          # private repository only
TESTS_REPO_USERNAME=<user>        # only if your Git host needs a user name other than x-access-token
```

**2. This repository sits beside the default library.** The console reads both and merges them; a test here overrides a library test with the same UUID.

```bash
CUSTOM_TESTS_REPO_URL=https://git.example.com/example-org/achilles-tests.git
CUSTOM_TESTS_REPO_BRANCH=main
CUSTOM_TESTS_REPO_TOKEN=<token>   # private repository only
CUSTOM_TESTS_REPO_USERNAME=<user>
```

A token is sent only over `https://`. The token needs read access to the repository and nothing more.

On a server install (`scripts/deploy-server.sh` or `achilles-installer`), put these keys in `deploy.config.env`, not in `backend/.env`: the deploy script rewrites `backend/.env` from `deploy.config.env` on every run, so a key set only in `backend/.env` is lost on the next run.

## Layout

```
.
├── tests_source/                  # the console reads tests from here only
│   ├── cyber-hygiene/
│   │   └── shared/                # code shared by the cyber-hygiene tests
│   ├── intel-driven/
│   │   └── <uuid>/                # one folder per test, named with its UUID
│   ├── mitre-top10/
│   └── phase-aligned/
├── preludeorg-libraries/          # Go libraries the tests import (endpoint, dropper)
├── utils/                         # build helpers: codesign, resolve_org.sh, resolve_es.sh
├── signing-certs/                 # your signing certificates (ignored by git, see below)
├── scripts/new-test.sh            # start a new test from an existing one
├── KIT_VERSION                    # version of the test kit this repository carries (the console reads it too)
├── AGENTS.md                      # the authoring contract
└── .github/workflows/validate.yml # checks every push and pull request
```

The console checks out only `tests_source/`, `preludeorg-libraries/` and `utils/`. Everything else is for you and your CI.

`preludeorg-libraries/go/tests/dropper/` holds Prelude's prebuilt dropper binaries (MIT licensed, built from the `src/` folder there), used by tests that drop files. Endpoint antivirus may flag them on a clone.

## Add a test

Start from the sample (or any test) that is closest to what you need. With the ProjectAchilles CLI ([install it](https://docs.projectachilles.io/docs/user-guide/cli/overview); `tests new` and `tests validate` work offline, with no sign-in):

```bash
achilles tests new intel-driven --from 3b741daf-7a43-453e-b436-2639877f26fa --name "My attack chain"
```

Without the CLI, the script does the same, with the same rules:

```bash
scripts/new-test.sh intel-driven 3b741daf-7a43-453e-b436-2639877f26fa "My attack chain"
```

Both copy the test under a new UUID into `tests_source/<category>/<new-uuid>/`, replace the old UUID everywhere (file names and contents), skip build outputs, and write the name into the metadata header and the README heading. Then edit the code and the documents: see AGENTS.md.

## Check a test

```bash
achilles tests validate .               # the whole repository
achilles tests validate tests_source/intel-driven/<uuid>
```

It applies the console's own rules, offline: the layout, the metadata header, the README overview and score, the kit version, and files embedded in a binary that the version fingerprint does not cover. It needs no sign-in and no network. The CI workflow runs it on every push and pull request, and compiles every changed test for its target OS. `ACHILLES_REF` in `.github/workflows/validate.yml` names the ProjectAchilles release whose rules it applies: set it to the release your console runs and move it forward when you upgrade. Never set it below `v2.13.0`, the first release whose CLI has the `tests` commands.

## Build locally

```bash
# A single-binary test (no build_all.sh): from its folder
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o <uuid>.exe .

# A multi-stage test: from its folder
./build_all.sh
```

The console builds the same way: `go build .` for the OS of the test's `//go:build` tag, or the test's `build_all.sh`.

**Signing.** The console signs with its own active certificate; nothing in this repository is needed for that. To sign a local build, either set `F0_SIGN_CERT_PATH` (a PFX) and `F0_SIGN_CERT_PASS_FILE` (a file holding its password), or copy `signing-certs/organization-registry.example.json` to `signing-certs/organization-registry.json`, put your organization's certificate next to it (`certificateFile`) with its password in `signing-certs/.<certificateFile>.txt`, and pass `--org <shortName>` to `build_all.sh`. Everything in `signing-certs/` except the example is ignored by git: never commit a certificate or a password.

## The sample tests

| UUID | Category | What it shows |
|------|----------|---------------|
| `af6b2c67-2b9d-42c0-bbee-2a40c03bfb08` | `mitre-top10` | A single-binary test: write a file, check for quarantine, clean up |
| `3b741daf-7a43-453e-b436-2639877f26fa` | `intel-driven` | A multi-stage test: `build_all.sh`, two stage binaries, `bundle_results.json` |

Both are harmless, so on most endpoints they report **101** (nothing stopped them). They are references, not evidence: do not schedule them as part of a real assessment. Delete them once you have tests of your own, or keep them to copy from.

## Update the kit

`KIT_VERSION` says which version of the test kit (the logger `test_logger*.go`, the organization resolver `org_resolver.go`, and the results protocol) this repository carries. Each kit file in a test starts with `// achilles-kit: <n>`. The console flags a test whose kit is older than the oldest it supports.

To update, compare your repository with the published template, [`projectachilles/test-library-template`](https://github.com/projectachilles/test-library-template), and copy these over yours:

```bash
git remote add template https://github.com/projectachilles/test-library-template.git   # once
git fetch template
git diff HEAD template/main --stat -- KIT_VERSION preludeorg-libraries utils scripts .github AGENTS.md
```

- `KIT_VERSION`
- `preludeorg-libraries/`
- `utils/codesign`, `utils/resolve_org.sh`, `utils/resolve_es.sh`
- `scripts/new-test.sh`
- `.github/workflows/validate.yml` (keep your `ACHILLES_REF`, or move it to your console's release)
- `AGENTS.md`

Checklist:

1. Copy the folders and files above, then read the template's AGENTS.md for what changed.
2. In each test that should follow the new kit, replace `test_logger.go`, its `test_logger_<os>.go` files and `org_resolver.go` with the copies from the template's samples, and check that each starts with the new `// achilles-kit: <n>`.
3. Run `achilles tests validate .` and fix what it reports.
4. Commit, push, **Sync** in the console, then **Build & Sign** the tests.

A change under `preludeorg-libraries/`, to `utils/resolve_org.sh`, under `utils/codesign`, or in a category's `shared/` folder changes the version of every test that builds with it: after the Sync those tests read **Rebuild needed**. That is expected.

## More

- [Your own test library](https://docs.projectachilles.io/docs/user-guide/test-browser/own-test-library): the console settings in detail, sync, troubleshooting
- [Writing tests for Achilles](https://docs.projectachilles.io/docs/user-guide/test-browser/writing-tests): the authoring guide
