# About

SBOM tooling gives a set of bazel rules that generates a Software Bill of Materials
in SPDX 2.3 and CycloneDX 1.6 format for a given Bazel target.

# Setup

## 1. Configure MODULE.bazel

Add the SBOM metadata extension in your **root** MODULE.bazel:

```starlark
sbom_ext = use_extension("@score_sbom//:extensions.bzl", "sbom_metadata")
use_repo(sbom_ext, "sbom_metadata")
```

Git overrides are discovered automatically from the root module and its includes.
Use `track_module` to read a dependency's declared version from its `MODULE.bazel`,
including when using a local or Git override:

```starlark
sbom_ext = use_extension("@score_sbom//:extensions.bzl", "sbom_metadata")
sbom_ext.track_module(name = "score_baselibs")
sbom_ext.track_module(name = "score_kyron")
use_repo(sbom_ext, "sbom_metadata")
```

## 2. Add SBOM Target in BUILD

```starlark
load("@score_sbom//:defs.bzl", "sbom")

sbom(
    name = "my_sbom",
    targets = ["//my/app:binary"],
    component_name = "my_application",
    component_version = "1.0.0",
    module_lockfiles = [
        "@score_crates//:MODULE.bazel.lock",
        ":MODULE.bazel.lock",
    ],
    python_lockfiles = ["//path/to:requirements.txt.lock"],
    auto_crates_cache = True,
    auto_cdxgen = True,
)
```

## SBOM modes

The rule supports two complementary SBOM modes. The modes are selected by the
consumer's `BUILD` file; they are not separate Bazel rules.

### Product mode

Product mode describes software delivered by the project. Pass the product or
runtime binaries and libraries in `targets`, and enable the collectors needed
for their shipped dependencies. Product SBOMs commonly emit both SPDX and
CycloneDX:

```starlark
sbom(
    name = "product_sbom",
    targets = ["//app:runtime_binary"],
    component_name = "my_product",
    output_formats = ["spdx", "cyclonedx"],
    module_lockfiles = [":MODULE.bazel.lock"],
    auto_cdxgen = True,
    auto_crates_cache = True,
)
```

### Tool qualification mode

Tool mode describes software used to build, test, or generate documentation.
It is kept separate from product mode because these components are not product
runtime dependencies. Pass build-tool and documentation targets, use SPDX for
the qualification inventory when required, and add the lockfiles and files
used by those tools:

```starlark
sbom(
    name = "build_tools_sbom",
    targets = [
      "//:docs",
      "//tools:build_tool",
      "@docs_as_code//:plantuml",
    ],
    component_name = "my_product_build_tools",
    output_formats = ["spdx"],
    auto_cdxgen = False,
    auto_crates_cache = False,
    python_lockfiles = [
      "//tools:requirements.txt.lock",
      "@docs_as_code//:requirements_lock",
    ],
    java_files = ["@docs_as_code//:plantuml.jar"],
    exclude_patterns = ["rules_python++pip+"],
)
```

The Python collector reads pinned pip-compile lockfiles and emits PyPI
components with versions and SHA-256 hashes. The Java collector inventories
declared `.jar` or other Java files as file-level components, including the
file name, size, and SHA-256 checksum. This is useful for tools such as
PlantUML, where the Python integration and the Java JAR are separate artifacts.

The host Java runtime itself (for example, the `java` executable installed by
the operating system) is not a Bazel file input and therefore is not collected
by `java_files`; it must be supplied through a separate host-tool inventory if
the qualification scope requires the JDK installation as well.

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `name` | *(required)* | Rule name; also used as the output filename prefix (e.g. `my_sbom` → `my_sbom.spdx.json`). |
| `targets` | *(required)* | Bazel targets whose transitive dependencies are included in the SBOM. |
| `component_name` | rule `name` | Name of the root component written into the SBOM; defaults to the rule name if omitted. |
| `component_version` | `None` | Version string for the root component; auto-detected from the module graph when omitted. |
| `component_license` | `None` | SPDX license expression for the root component; SCORE components without explicit license metadata default to `Apache-2.0`. |
| `module_lockfiles` | `[]` | `MODULE.bazel.lock` files used to find versions and check downloaded metadata. C++ projects need `:MODULE.bazel.lock`; Rust projects should also pass `@score_crates//:MODULE.bazel.lock`. |
| `auto_registry_cache` | `True` | Uses Bazel for the root lockfile alone and Python for other lockfile lists. Set to `False` to disable automatic downloads. A supplied `registry_cache` always takes precedence. |
| `registry_cache` | `None` | Registry metadata from `sbom_registry_cache` or a previously downloaded offline cache. Checked against the lockfile before use. Replaces automatic downloads; do not edit it by hand. |
| `python_lockfiles` | `[]` | One or more pip-compile lockfiles (`requirements.txt.lock`) used to add pinned PyPI packages, SHA-256 hashes, and license expressions from DASH. Packages that DASH cannot verify retain `NOASSERTION`; descriptions are not enriched yet and remain `Missing`. |
| `auto_python_cache` | `True` | Generates Python package metadata from `python_lockfiles`; set to `False` to disable it. |
| `java_files` | `[]` | Java or JAR files to inventory as file-level components. Each file gets its name, size, and SHA-256 checksum; this does not inventory the host Java runtime. |
| `auto_crates_cache` | `True` | Collects Rust licenses from available `Cargo.toml` files, with an exact-version crates.io fallback. Description and supplier lookup still require network access. Set to `False` to disable collection. |
| `cargo_lockfile` | `None` | Path to a `Cargo.lock` file for crate enumeration; not needed when `module_lockfiles` is provided, as a synthetic `Cargo.lock` is generated from it automatically. **Deprecated — will be removed in a future release.** |
| `cdxgen_sbom` | `None` | Label to a pre-generated cdxgen CycloneDX JSON file; alternative to `auto_cdxgen` for C++ projects where automatic scanning is disabled or restricted in CI. Ignored for pure Rust projects. |
| `auto_cdxgen` | `False` | Runs cdxgen automatically inside the Bazel build using Bazel-managed Node/npm (no host `npm` or `nvm` installation required). Uses `no-sandbox` execution to scan the source tree. Ignored for pure Rust projects. |
| `cdxgen_version` | `"12.1.4"` | Pinned npm version for `@cyclonedx/cdxgen` used by `auto_cdxgen`; override to upgrade/downgrade deterministically. |
| `output_formats` | `["spdx", "cyclonedx"]` | List of output formats to generate; valid values are `"spdx"` and `"cyclonedx"`. |
| `output_dir` | `None` | Directory where `bazel run :<name>_export` copies the selected reports. Accepts an absolute path or a path relative to the workspace root. |
| `producer_name` | `"Eclipse Foundation"` | Organisation name recorded as the SBOM producer. |
| `producer_url` | Eclipse S-CORE URL | URL of the SBOM producer organisation. When this is a `https://github.com/<owner>` URL, the `<owner>` segment is also used as the GitHub namespace in the root component's `pkg:github/…` PURL. For non-GitHub URLs the PURL namespace falls back to `eclipse-score`. |
| `sbom_authors` | `None` | List of author strings written into SBOM metadata; defaults to `producer_name` when omitted. |
| `namespace` | `https://eclipse.dev/score` | URI used as the SPDX document namespace and CycloneDX serial number base. |
| `generation_context` | `None` | CycloneDX lifecycle phase label (e.g. `"build"`, `"release"`). |
| `sbom_tools` | `None` | List of tool name strings recorded in SBOM metadata alongside the generator itself. |
| `exclude_patterns` | `None` | List of repo name substrings to exclude from the dependency graph (e.g. build tools, test frameworks). |
| `dep_module_files` | `None` | `MODULE.bazel` files from dependency modules used for additional automatic version extraction. |
| `metadata_json` | `@sbom_metadata//:metadata.json` | Label to the metadata JSON produced by the `sbom_metadata` Bazel extension; rarely needs changing. |

## 3. Prerequisites

These are needed on the build machine of a project that *uses* these rules. To
work on this repository itself, see [Development](#development) instead.

No host-level installation of `nvm`, `npm`, or `node` is required: both `auto_cdxgen`
and `auto_crates_cache` run via Bazel-managed tooling (the Node toolchain and a
Python `py_binary`, respectively).

`python_lockfiles` is the one exception: when provided, `auto_python_cache`
runs DASH license enrichment by default, which shells out to
`uvx dash-license-scan` — a Java-based tool — so a host JRE is still required
whenever `python_lockfiles` is used. `auto_crates_cache` does not have this
dependency; it reads local crate manifests and uses the crates.io API.

The first crate metadata run may take several minutes: crates.io requests are
limited to one per second. Bazel reuses the cache while its inputs remain unchanged.

If your environment blocks required network access, set `auto_cdxgen = False` and provide `cdxgen_sbom` explicitly.

### Open Point: Full Hermeticity

`auto_cdxgen` is closer to hermetic now because it uses Bazel-managed Node/npm instead of host tooling.
It is not fully hermetic yet: `npm exec --package @cyclonedx/cdxgen@<version>` may still require network access during the build action.
Until offline package pinning/caching is introduced, air-gapped or fully reproducible pipelines should keep `auto_cdxgen = False` and pass a pre-generated `cdxgen_sbom`.

## 4. Build

```bash
bazel build //:my_sbom
```

## 5. Output

Generated in `bazel-bin/`:

- `my_sbom.spdx.json` — SPDX 2.3
- `my_sbom.cdx.json` — CycloneDX 1.6
- `my_sbom_crates_metadata.json` — Rust crate cache (if `auto_crates_cache = True`)
- `my_sbom_registry_metadata.json` — Downloaded registry metadata
- `my_sbom_cdxgen.cdx.json` — C++ scan output (if `auto_cdxgen = True`)

To export reports outside `bazel-bin`, set `output_dir` on the integration's
SBOM target in its `BUILD` file:

```starlark
sbom(
    name = "my_sbom",
    targets = ["//src:my_app"],
    output_dir = "reports/sbom",
)
```

Run `bazel run //:my_sbom_export` to build the reports and copy them to
`reports/sbom/` in the workspace. The command creates the directory and
replaces files with the same report names on subsequent runs.
`bazel build //:my_sbom` continues to produce the ordinary Bazel artifacts.

---

## Architecture

```
                        ┌──────────────────┐
                        │   Bazel build    │
                        └────────┬─────────┘
                                 │
                 ┌───────────────┼───────────────┐
                 │               │               │
                 v               v               v
          MODULE.bazel     Bazel targets    Lockfiles
                 │               │               │
                 v               v               v
          metadata.json    _deps.json      License + metadata
         (module versions)  (dep graph,     (crates.io API
                     dep edges)      + cdxgen)
                 └───────────────┼───────────────┘
                                 │
                                 v
                        ┌──────────────────┐
                        │ sbom_generator   │
                        │ (match & resolve)│
                        └────────┬─────────┘
                                 │
                        ┌────────┴────────┐
                        v                 v
                   .spdx.json        .cdx.json
```

**Data sources:**
- **Bazel module graph** — version, PURL, and registry info for `bazel_dep` modules
- **Bazel aspect** — transitive dependency graph and external repo dependency edges
- **dash-license-scan** — Python license data from the Eclipse Foundation and ClearlyDefined services
- **Crate manifests and crates.io API** — Rust licenses from local manifests first; API fallback, descriptions, and suppliers from crates.io
- **cdxgen** — C++ dependency licenses, descriptions, and suppliers

### Git dependencies

Supply `module_lockfiles` for Rust source information, even when
`auto_crates_cache = False`.

- Git modules keep an available declared version. Empty, `unknown`, or `0.0.0`
  versions fall back to the Git tag or full commit SHA. Rust crates keep their
  crate version.
- Git PURLs identify the pinned revision, for example
  `pkg:github/qorix-group/iceoryx2@<commit>#iceoryx2-bb/lock-free`.
- Source notes record revisions and patches. Child dependencies need their own
  source information, they do not inherit a parent's Git revision.
- Reports remove URL login credentials and recognized authentication parameters.
  Patch commands are represented by hashes to avoid publishing embedded secrets.
  Keep original lockfiles and metadata caches private; they retain source evidence.
- Missing values are omitted or reported as `NOASSERTION` in SPDX. Local Git
  paths remain in source notes without generated PURLs. Incomplete source
  discovery produces warnings while conflicting dependency sources stop generation.

### Automated Metadata Sources

All license, hash, supplier, and description values are derived from automated sources: `MODULE.bazel.lock`, registry metadata verified against that lockfile, `http_archive` rules, dash-license-scan (Python), crates.io API (Rust), and cdxgen (C++). Cache files such as `cpp_metadata.json` must never be hand-edited.

CPE, aliases, and pedigree are the only fields that may be set manually via `sbom_ext.license()`, as they represent identity and provenance annotations that cannot be auto-deduced.

### Required SBOM Fields (CISA 2025)

Every component entry in the generated SBOM must include the following fields, as mandated by CISA 2025 minimum elements:

| Field | SPDX 2.3 | CycloneDX 1.6 | Source | Description |
|---|---|---|---|---|
| Component name | `name` | `components[].name` | Extracted | Human-readable name of the dependency (e.g. `serde`, `boost.mp11`). |
| Component version | `versionInfo` | `components[].version` | Extracted | Exact released version string used in the build. |
| Component hash (SHA-256) | `checksums[SHA256]` | `components[].hashes` | Extracted | Hash of the package archive or file. Registry archive hashes come from `source.json.integrity`, after checking `source.json` against the lockfile. |
| Software identifier (PURL) | `externalRefs[purl]` | `components[].purl` | Extracted | Package URL uniquely identifying the component by ecosystem, name, and version (e.g. `pkg:cargo/serde@1.0.228`). |
| License expression | `licenseDeclared`, `licenseConcluded` | `components[].licenses` | Extracted | SPDX license expression the package states and the one concluded for it (e.g. `Apache-2.0 OR MIT`); see [Declared and Concluded Licenses](#declared-and-concluded-licenses). |
| Dependency relationships | `relationships[DEPENDS_ON]` | `dependencies` | Extracted | Graph edges recording which component depends on which, enabling consumers to reason about transitive exposure. |
| Supplier | `supplier` | `components[].supplier.name` | Extracted | Organisation or individual that distributes the component (e.g. the crates.io publisher name). |
| Component description | `description` | `components[].description` | Extracted | Short human-readable summary of what the component does; set to `"Missing"` when no source can provide it. |
| SBOM author | `creationInfo.creators` | `metadata.authors` | Configured | Entity responsible for producing this SBOM document; set via `producer_name` in the `sbom()` rule (default: Eclipse Foundation). |
| Tool name | `creationInfo.creators` | `metadata.tools` | Auto-generated | Name and version of the tool that generated the SBOM. |
| Timestamp | `creationInfo.created` | `metadata.timestamp` | Auto-generated | ISO-8601 UTC timestamp recording when the SBOM was generated. |
| Generation context (lifecycle) | — | `metadata.lifecycles` | Auto-generated | CycloneDX lifecycle phase at which the SBOM was produced (e.g. `build`). |

Legend: **Extracted** — derived automatically from the Bazel dependency graph, lockfiles, or external registries (crates.io, cdxgen). **Configured** — comes from an `sbom()` rule parameter with a sensible default. **Auto-generated** — computed at build time with no user input required.

Fields are populated automatically from the sources described in [Automated Metadata Sources](#automated-metadata-sources) and [License Data by Language](#license-data-by-language). If a source cannot provide a value (e.g. cdxgen cannot resolve a C++ component), the field is omitted rather than filled with incorrect data — except for description, which is set to `"Missing"` to make the gap visible.

### Registry checksums

The lockfile stores the hash of `source.json`. That file contains the archive's
hash in `integrity`. The tool checks `source.json` and writes the archive hash
and URL to the SBOM. Download errors or invalid metadata fail the build. If no SHA-256
archive hash is available, it is omitted. This hash covers the downloaded
archive, before any patches or build steps.

#### Authenticated registries

If `sbom()` uses only the root `MODULE.bazel.lock`, no extra setup is needed.
It automatically uses Bazel's configured credential helpers.

If the lockfile is missing or stale, build your application first, then
build the SBOM in a separate Bazel invocation.

For **multiple or custom lockfiles**, the default Python downloader cannot
use Bazel credential helpers. If a registry requires authentication (HTTP
401, 403 or sometimes 404), configure Bazel downloads in the root `MODULE.bazel`:

```starlark
sbom_registry_cache = use_repo_rule(
    "@score_sbom//:registry.bzl",
    "sbom_registry_cache",
)
sbom_registry_cache(
    name = "sbom_registry",
    module_lockfiles = ["//:MODULE.bazel.lock", "@other_module//:MODULE.bazel.lock"],
)
```

Pass the cache and the same lockfiles to `sbom()` in `BUILD.bazel`:

```starlark
sbom(
    name = "my_sbom",
    targets = ["//my/app:binary"],
    module_lockfiles = ["//:MODULE.bazel.lock", "@other_module//:MODULE.bazel.lock"],
    registry_cache = "@sbom_registry//:registry_metadata.json",
)
```

The rule verifies each `source.json` against its lockfile hash, skips
`"not found"` entries and rejects conflicting hashes across lockfiles.

#### Offline builds

For public registries, download the metadata first:

```bash
bazel run @score_sbom//scripts:generate_registry_metadata_cache_bin -- \
  "$PWD/registry_metadata.json" --module-lock "$PWD/MODULE.bazel.lock"
```

Set `registry_cache = ":registry_metadata.json"` in `sbom()` to use that file.
Repeat `--module-lock` for each lockfile used by the rule. The Python generator
accepts the same file through `--registry-cache`.

### Component Scope

Only transitive dependencies of the declared build targets are included. Build-time tools (compilers, build systems, test frameworks) are excluded via `exclude_patterns`.

Different versions of a component are kept as separate SBOM entries. Bazel Rust
caches use `repo:<repository>` keys to keep source metadata separate. Standalone
lockfile collection uses `name@version` keys; older caches remain supported.
Generation stops if the same crate name/version is selected from different Bazel
repositories unless their sources and modifications match, backed by the same
archive checksum or full Git commit. A matching Git tag alone is not sufficient.

### License Data by Language

- **Rust**: Direct `package.license` expressions come from the selected crate's `Cargo.toml`. Missing expressions use an exact-version API fallback only for confirmed, unpatched crates.io sources. Workspace inheritance and `license-file` processing are deferred. The cache records `license_source` or an unresolved `license_error`. Description/supplier lookup still uses the API, including the existing base-name fallback for platform forks. Optional `dash-license-scan` remains available and adds a concluded license.
- **Python**: Concluded licenses via dash-license-scan (Eclipse Foundation + ClearlyDefined), using `pypi/pypi/-/<name>/<version>` identifiers generated from pip-compile lockfiles. Descriptions and suppliers are not enriched yet.
- **C++**: Declared licenses, descriptions, and suppliers via cdxgen source tree scan. There is no dash-license-scan integration for C++ — it does not support `pkg:generic/...` PURLs used by BCR modules. If cdxgen cannot resolve a component, its description is set to `"Missing"` and its license field is empty.

### Declared and Concluded Licenses

SPDX 2.3 separates the license a package states (`licenseDeclared`) from the
license the SBOM producer concludes (`licenseConcluded`).

| Source | Reads | Gives |
|---|---|---|
| `Cargo.toml` | `package.license` of the selected crate | Declared |
| crates.io | License of the exact version; only for confirmed, unpatched crates.io sources whose manifest has none | Declared |
| cdxgen | Source tree scan, matched to a component by name (`auto_cdxgen` or `cdxgen_sbom`) | Declared |
| `component_license` | The `sbom()` attribute, for the root package | Declared |
| `sbom_ext` metadata | `license`, `http_archive` and `git_repository` tags in `MODULE.bazel` | Concluded |
| dash-license-scan | Eclipse Foundation and ClearlyDefined data; Python by default, Rust only with `--use-dash-license-scan` | Concluded |
| S-CORE default | `Apache-2.0` for `score_*` names | Concluded |
| BCR table | `BCR_KNOWN_LICENSES`, by module or parent name | Concluded |

The concluded license is the first of:

1. `sbom_ext` metadata
2. dash-license-scan
3. The declared license
4. The S-CORE default or the BCR table

`licenseComments` names the source of the concluded license and compares it
with the declared one: they match (the order of a flat `AND`/`OR` list does not
count), the conclusion selects from the declared alternatives, or they differ.
If no license was declared, the comment gives the reason the crate cache
recorded.

CycloneDX 1.6 holds one license expression per component. `licenses` holds the
concluded license with `acknowledgement: concluded`. The declared license and
the comment are the properties `score:license:declared` and
`score:license:comments`.

### Output Format Versions

- **SPDX 2.3**: Migration to SPDX 3.0 is deferred until it is supported in production by at least one major consumer (Trivy, GitHub Dependabot, or Grype) and the reference Python library no longer marks its own 3.0 support as experimental. Neither condition was met when this was last reviewed. `LicenseRef-*` identifiers are declared in `hasExtractedLicensingInfos` as required by SPDX 2.3; supplier is emitted as `Organization: <name>`.
- **CycloneDX 1.6**: Emitted with `"specVersion": "1.6"` and `"$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json"`.


SPDX output includes dependency links between packages from the Bazel graph,
as well as the root package's dependency list. Links use exact package versions.
Links to omitted packages and self-dependencies are skipped.

## How design is tested

Two layers: unit tests over the generator internals, and an end-to-end
integration test that builds a real project through the public `sbom()` macro.

```bash
# From sbom-tool/ — unit tests, against captured fixtures
bazel test //tests/...

# From sbom-tool/examples/dummy_project/ — end-to-end, against a real build
bazel test //...

# From examples/dummy_project/ — registry checksum test (needs network)
bazel test //:registry_smoke_test

# From sbom-tool/ — local authenticated registry (POSIX, Bazel, network)
python3 tests/test_registry_auth_integration.py -v
```

Sbom was also tested by external tool
https://sbomgenerator.com/tools/validator

### End-to-end integration test

`examples/dummy_project` is a small C++ and Rust project that consumes these
rules the way a downstream repository does: it declares `bazel_dep(name =
"score_sbom")` (resolved through `local_path_override` to the checkout), calls
`sbom()` on a `cc_binary` and a `rust_binary`, and asserts the resulting SPDX
and CycloneDX documents in `sbom_test.py`.

It is a **separate Bazel module**, listed in the repository root `.bazelignore`,
so it must be built from its own directory and never leaks its dependencies
(`nlohmann_json`, `rules_rust`, `score_crates`) into consumers of `@score_sbom`.
Its `MODULE.bazel.lock` is tracked in git for the same reason the root one is,
plus one of its own: the `sbom()` target consumes the lockfile as a build input,
so a checkout without it fails to build.

`auto_cdxgen` and `auto_crates_cache` are off, so the test needs no npm and no
calls to dash-license-scan or crates.io during SBOM generation. A cold build
still fetches bzlmod modules and toolchains from the configured registries like
any other Bazel build. The test covers the aspect, the rule and the module
extension — the parts no fixture can cover — rather than full license
enrichment.

### Tests description

| Test file | Bazel target | What it covers |
|---|---|---|
| `test_bcr_known_licenses.py` | `test_bcr_known_licenses` | `BCR_KNOWN_LICENSES` table; `apply_known_licenses()` priority chain (5 levels); `resolve_component()` integration after license resolution |
| `test_cpp_enrich_checksum.py` | `test_cpp_enrich_checksum` | `enrich_components_from_cpp_cache()` field propagation (checksum, normalised names, parent match); no-manual-curation rule on `cpp_metadata.json` |
| `test_cyclonedx_formatter.py` | `test_cyclonedx_formatter` | CycloneDX 1.6 document structure; license encoding (single id vs compound expression); `or`/`and` normalisation; dependency graph; `_normalize_spdx_license()` |
| `test_licenses.py` | `test_licenses` | Concluded-license priority in any collection order; SPDX `licenseDeclared`/`licenseConcluded`/`licenseComments`; CycloneDX `acknowledgement` and license properties; crate cache entries; cdxgen versus BCR defaults and `sbom_ext` metadata; duplicates; end-to-end output |
| `test_spdx_formatter.py` | `test_spdx_formatter` | SPDX 2.3 document structure; PURL as externalRef; SHA-256 checksums; DESCRIBES/DEPENDS_ON relationships; `hasExtractedLicensingInfos` for `LicenseRef-*`; `_normalize_spdx_license()` |
| `test_sbom_generator.py` | `test_sbom_generator` | `filter_repos()`; `resolve_component()` (all 8 repo-type branches); `deduplicate_components()`; `parse_module_bazel_files()`; `parse_module_lockfiles()`; `mark_missing_cpp_descriptions()`; `main()` end-to-end (15 scenarios: SPDX/CycloneDX output, BCR licenses, crate_universe, exclude patterns, version auto-detect, dep_module_files, module_lockfiles, --crates-cache, --cdxgen-sbom, output file selection) |
| `test_registry_checksums.py` | `test_registry_checksums` | Correct archive hashes in both formats, invalid metadata, download failures, and version mismatches. Runs offline. |
| `test_generate_crates_metadata_cache.py` | `test_generate_crates_metadata_cache` | `parse_dash_summary()`; `parse_module_bazel_lock()`; `generate_synthetic_cargo_lock()`; end-to-end summary CSV round-trip |
| `test_generate_cpp_metadata_cache.py` | `test_generate_cpp_metadata_cache` | `convert_cdxgen_to_cache()`: version, license (id/name/expression/AND), supplier (name/publisher fallback), PURL, URL from externalReferences, description |
| `test_spdx_to_github_snapshot.py` | `test_spdx_to_github_snapshot` | `convert_spdx_to_snapshot()`: top-level fields; direct vs. indirect classification; package filtering; manifest naming; `pkg:generic/` PURL support |
| `test_real_sbom_integration.py` | `test_real_sbom_integration` | End-to-end generation from captured `reference_integration` fixtures (baselibs, kyron, orchestrator): SPDX and CycloneDX validity; package counts; crate license enrichment and checksums; module version enrichment from the lockfile; `LicenseRef-*` declarations; bom-ref uniqueness; every SPDXID resolving to a real node |
| `examples/dummy_project/sbom_test.py` | `//:sbom_test` (in `examples/dummy_project`) | The SBOM of an actual Bazel build: SPDX 2.3 and CycloneDX 1.6 headers, root component identity, one C++ (`nlohmann_json`) and one Rust (`serde`) dependency proving both toolchain paths were traversed, license fields on every package, no dangling SPDXID or bom-ref, and the two formats agreeing on the component set |

## Development

Prerequisites for *using* these rules in your own project are covered in
[3. Prerequisites](#3-prerequisites). This section is about
working on this repository itself.

### Prerequisites

The Bazel version is pinned in `.bazelversion`, so contributors need
[bazelisk](https://github.com/bazelbuild/bazelisk) rather than a distribution
package. A distro `bazel` reads the pin but only looks for that version under
`/usr/bin`, and fails with `requires Bazel <version> ... but it wasn't found`:

```bash
curl -Lo ~/.local/bin/bazel \
  https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-amd64
chmod +x ~/.local/bin/bazel
```

`MODULE.bazel.lock` is tracked in git: it pins the exact resolved dependency
graph, which matters here because `.bazelrc` resolves against the mutable `main`
branch of the score registry. After changing `MODULE.bazel`, regenerate it:

```bash
bazel mod tidy
bazel mod deps
git add MODULE.bazel MODULE.bazel.lock
```

CI fails if the lockfile is stale, so commit it in the same change.

### Continuous integration

Every pull request runs:

| Workflow | Job | What it does |
|---|---|---|
| `tests.yml` | `unit_tests` | `bazel test //tests/...` |
| `tests.yml` | `integration_test` | `bazel test //...` in `examples/dummy_project` — builds the example and checks its SBOM |
| `tests.yml` | `registry_auth` | `python3 tests/test_registry_auth_integration.py -v` — checks registry authentication and archive checksums |
| `format.yml` | `formatting-check` | `//tools:format.check` (`ruff format`, buildifier, yamlfmt) via `eclipse-score/cicd-workflows` |
| `copyright.yml` | `copyright-check` | `//tools:copyright-check` via `eclipse-score/cicd-workflows` |
| `bzlmod-lock.yml` | `bzlmod-lock` | `bazel mod tidy` + `bazel mod deps --lockfile_mode=error` via `eclipse-score/cicd-workflows` |

The formatting job checks layout only — it is not a linter. Unused imports,
undefined names and similar are not gated.

Fix formatting and license headers locally with:

```bash
bazel run //tools:format.fix
bazel run //tools:copyright-fix
```

The license header text comes from the shared `score_tooling` template, so it is
identical to every other eclipse-score repository.

---
