# *******************************************************************************
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
# *******************************************************************************

"""SBOM generation rule implementation.

This module contains the main _sbom_impl rule that combines data from
the aspect (target dependencies) with metadata from the module extension
to generate SPDX and CycloneDX format SBOMs.
"""

load(":aspect.bzl", "sbom_aspect")
load(":providers.bzl", "SbomDepsInfo")

def crate_metadata_inputs(repositories, edges, manifests):
    """Keep network collection independent of SBOM config and internal targets."""
    selected = {repo: True for repo in repositories}
    for edge in edges:
        if "::" in edge:
            selected[edge.split("::", 1)[1].rstrip("+")] = True
    selected = sorted([
        repo
        for repo in selected
        if any([marker in repo for marker in ["crate_index__", "crates_io__", "_crates__", "crate+"]])
    ])
    return {
        "external_repos": selected,
        "crate_manifests": {repo: manifests[repo] for repo in selected if repo in manifests},
    }

def _sbom_impl(ctx):
    """Generates SBOM by combining aspect data with extension metadata.

    Args:
        ctx: The rule context

    Returns:
        DefaultInfo with generated SBOM files
    """

    # Collect all external repos used by targets
    all_external_repos = depset(transitive = [
        target[SbomDepsInfo].external_repos
        for target in ctx.attr.targets
    ])
    crate_manifests = depset(transitive = [
        target[SbomDepsInfo].crate_manifests
        for target in ctx.attr.targets
    ]).to_list()

    # Collect all transitive deps
    all_transitive_deps = depset(transitive = [
        target[SbomDepsInfo].transitive_deps
        for target in ctx.attr.targets
    ])

    # Collect external dependency edges
    all_external_dep_edges = depset(transitive = [
        target[SbomDepsInfo].external_dep_edges
        for target in ctx.attr.targets
    ])

    # Get the metadata JSON file from the extension
    metadata_file = ctx.file.metadata_json

    # Create input file with dependency info for Python generator
    deps_json = ctx.actions.declare_file(ctx.attr.name + "_deps.json")

    # Build target labels list
    target_labels = [str(t.label) for t in ctx.attr.targets]

    # Infer scan root for cdxgen:
    # - If all targets come from the same external repo, scan that repo tree.
    # - Otherwise scan the current execroot.
    target_repos = []
    for t in ctx.attr.targets:
        repo = t.label.workspace_name
        if repo and repo not in target_repos:
            target_repos.append(repo)
    cdxgen_scan_root = "."
    if len(target_repos) == 1:
        cdxgen_scan_root = "external/{}".format(target_repos[0])

    # Build exclude patterns list
    exclude_patterns = ctx.attr.exclude_patterns

    # Collect MODULE.bazel files from dependency modules for version extraction
    dep_module_paths = [f.path for f in ctx.files.dep_module_files]
    module_lock_paths = [f.path for f in ctx.files.module_lockfiles]
    python_lock_paths = [f.path for f in ctx.files.python_lockfiles]
    java_file_paths = [f.path for f in ctx.files.java_files]

    deps_data = {
        "external_repos": all_external_repos.to_list(),
        "crate_manifests": {f.owner.workspace_name: f.path for f in crate_manifests},
        "transitive_deps": [str(d) for d in all_transitive_deps.to_list()],
        "external_dep_edges": all_external_dep_edges.to_list(),
        "target_labels": target_labels,
        "exclude_patterns": exclude_patterns,
        "dep_module_files": dep_module_paths,
        "module_lockfiles": module_lock_paths,
        "python_lockfiles": python_lock_paths,
        "java_files": java_file_paths,
        "config": {
            "producer_name": ctx.attr.producer_name,
            "producer_url": ctx.attr.producer_url,
            "component_name": ctx.attr.component_name if ctx.attr.component_name else ctx.attr.name,
            "component_version": ctx.attr.component_version,
            "component_license": ctx.attr.component_license,
            "namespace": ctx.attr.namespace,
            "sbom_authors": ctx.attr.sbom_authors,
            "generation_context": ctx.attr.generation_context,
            "sbom_tools": ctx.attr.sbom_tools,
        },
    }

    ctx.actions.write(
        output = deps_json,
        content = json.encode(deps_data),
    )

    # Declare outputs
    outputs = []
    args = ctx.actions.args()
    args.add("--input", deps_json)
    args.add("--metadata", metadata_file)

    if "spdx" in ctx.attr.output_formats:
        spdx_out = ctx.actions.declare_file(ctx.attr.name + ".spdx.json")
        outputs.append(spdx_out)
        args.add("--spdx-output", spdx_out)

    if "cyclonedx" in ctx.attr.output_formats:
        cdx_out = ctx.actions.declare_file(ctx.attr.name + ".cdx.json")
        outputs.append(cdx_out)
        args.add("--cyclonedx-output", cdx_out)

    # Build inputs list
    generator_inputs = [deps_json, metadata_file] + ctx.files.dep_module_files + ctx.files.module_lockfiles + ctx.files.java_files

    # Download registry metadata separately. The generator checks it against
    # the lockfile before reading the archive hashes.
    registry_cache = ctx.file.registry_cache
    if ctx.file.root_registry_cache:
        registry_cache = ctx.actions.declare_file(ctx.attr.name + "_registry_metadata.json")
        ctx.actions.symlink(output = registry_cache, target_file = ctx.file.root_registry_cache)
    elif not registry_cache and ctx.files.module_lockfiles and ctx.attr.auto_registry_cache:
        registry_cache = ctx.actions.declare_file(ctx.attr.name + "_registry_metadata.json")
        registry_args = ctx.actions.args()
        registry_args.add(registry_cache)
        for lock in ctx.files.module_lockfiles:
            registry_args.add("--module-lock", lock)
        ctx.actions.run(
            inputs = ctx.files.module_lockfiles,
            outputs = [registry_cache],
            executable = ctx.executable._registry_cache_script,
            arguments = [registry_args],
            mnemonic = "RegistryMetadataGenerate",
            progress_message = "Verifying registry archive metadata for %s" % ctx.attr.name,
            execution_requirements = {"requires-network": ""},
            use_default_shell_env = True,
        )
    if registry_cache:
        args.add("--registry-cache", registry_cache)
        generator_inputs.append(registry_cache)

    # Verbose flag for the DASH-based metadata cache scripts (CLI-only):
    # usage bazel build --define=score_sbom_verbose=true //:sbom
    is_verbose = ctx.var.get("score_sbom_verbose", "false").lower() in ("true", "1", "yes")

    # Collect crate licenses from declared manifests, with registry fallback.
    crates_cache = None
    if (crate_manifests or ctx.file.cargo_lockfile or ctx.files.module_lockfiles) and ctx.attr.auto_crates_cache:
        crates_cache = ctx.actions.declare_file(ctx.attr.name + "_crates_metadata.json")
        crates_input = ctx.actions.declare_file(ctx.attr.name + "_crates_input.json")
        ctx.actions.write(
            output = crates_input,
            content = json.encode(crate_metadata_inputs(
                deps_data["external_repos"],
                deps_data["external_dep_edges"],
                deps_data["crate_manifests"],
            )),
        )
        cache_inputs = [crates_input] + crate_manifests
        cache_args = ctx.actions.args()
        cache_args.add(crates_cache)
        cache_args.add("--deps-json", crates_input)
        if is_verbose:
            cache_args.add("--verbose")
        if ctx.file.cargo_lockfile:
            cache_inputs.append(ctx.file.cargo_lockfile)
            cache_args.add("--cargo-lock", ctx.file.cargo_lockfile)
        for lock in ctx.files.module_lockfiles:
            cache_inputs.append(lock)
            cache_args.add("--module-lock", lock)
        ctx.actions.run(
            inputs = cache_inputs,
            outputs = [crates_cache],
            executable = ctx.executable._crates_cache_script,
            arguments = [cache_args],
            mnemonic = "CratesCacheGenerate",
            progress_message = "Generating crates metadata cache for %s (crates.io: 1 request/sec; may take several minutes)" % ctx.attr.name,
            execution_requirements = {"requires-network": ""},
            use_default_shell_env = True,
        )

    # Add cdxgen SBOM if provided; otherwise auto-generate if enabled
    cdxgen_sbom = ctx.file.cdxgen_sbom
    if not cdxgen_sbom and ctx.attr.auto_cdxgen:
        # Use the Bazel-managed Node.js toolchain for hermetic execution.
        # node_info.npm is a self-contained wrapper executable (it resolves its
        # own node + npm-cli.js internally), not a JS file to hand to node, so
        # it must be run directly rather than passed as an argument to node.
        node_info = ctx.toolchains["@rules_nodejs//nodejs:toolchain_type"].nodeinfo
        cdxgen_sbom = ctx.actions.declare_file(ctx.attr.name + "_cdxgen.cdx.json")
        ctx.actions.run(
            outputs = [cdxgen_sbom],
            inputs = node_info.npm_sources,
            executable = node_info.npm,
            arguments = [
                "exec",
                "--yes",
                "--package=@cyclonedx/cdxgen@{}".format(ctx.attr.cdxgen_version),
                "--",
                "cdxgen",
                "-t",
                "cpp",
                "--deep",
                "-r",
                "-o",
                cdxgen_sbom.path,
                cdxgen_scan_root,
            ],
            mnemonic = "CdxgenGenerate",
            progress_message = "Generating cdxgen SBOM for %s" % ctx.attr.name,
            # cdxgen needs to recursively scan source trees. Running sandboxed with
            # only declared file inputs makes the scan effectively empty.
            # npm exec also resolves/downloads the pinned cdxgen package.
            # Known caveat: because the scanned tree isn't in `inputs`, Bazel's
            # action cache doesn't see source edits under cdxgen_scan_root, so a
            # rebuild that only touches those files (not module/BUILD files) can
            # reuse a stale cdxgen output. Not introduced by this rule — the
            # pre-toolchain implementation had this same gap.
            execution_requirements = {
                "no-sandbox": "1",
                "requires-network": "",
            },
            use_default_shell_env = True,
        )

    if cdxgen_sbom:
        args.add("--cdxgen-sbom", cdxgen_sbom)
        generator_inputs.append(cdxgen_sbom)

    if crates_cache:
        args.add("--crates-cache", crates_cache)
        generator_inputs.append(crates_cache)

    python_cache = None
    if ctx.files.python_lockfiles and ctx.attr.auto_python_cache:
        python_cache = ctx.actions.declare_file(ctx.attr.name + "_python_metadata.json")
        python_cache_args = [python_cache.path]
        if is_verbose:
            python_cache_args.append("--verbose")
        python_cache_args.extend([f.path for f in ctx.files.python_lockfiles])
        ctx.actions.run(
            inputs = ctx.files.python_lockfiles,
            outputs = [python_cache],
            executable = ctx.executable._python_cache,
            arguments = python_cache_args,
            mnemonic = "PythonMetadataGenerate",
            progress_message = "Generating Python metadata cache for %s" % ctx.attr.name,
            execution_requirements = {"requires-network": ""},
            use_default_shell_env = True,
        )

    if python_cache:
        args.add("--python-cache", python_cache)
        generator_inputs.append(python_cache)

    # Run Python generator
    ctx.actions.run(
        inputs = generator_inputs,
        outputs = outputs,
        executable = ctx.executable._generator,
        arguments = [args],
        mnemonic = "SbomGenerate",
        progress_message = "Generating SBOM for %s" % ctx.attr.name,
    )

    return [DefaultInfo(files = depset(outputs))]

sbom_rule = rule(
    implementation = _sbom_impl,
    attrs = {
        "targets": attr.label_list(
            mandatory = True,
            aspects = [sbom_aspect],
            doc = "Targets to generate SBOM for",
        ),
        "output_formats": attr.string_list(
            default = ["spdx", "cyclonedx"],
            doc = "Output formats: spdx, cyclonedx",
        ),
        "producer_name": attr.string(
            default = "Eclipse Foundation",
            doc = "SBOM producer organization name",
        ),
        "producer_url": attr.string(
            default = "https://projects.eclipse.org/projects/automotive.score",
            doc = "URL of the SBOM producer organisation. When this is a https://github.com/<owner> URL, the <owner> segment is also used as the GitHub namespace in the root component's pkg:github/… PURL (CycloneDX only). For non-GitHub URLs the PURL namespace falls back to 'eclipse-score'.",
        ),
        "component_name": attr.string(
            doc = "Component name (defaults to rule name)",
        ),
        "component_version": attr.string(
            default = "",
            doc = "Component version",
        ),
        "component_license": attr.string(
            default = "",
            doc = "SPDX license for the main component",
        ),
        "sbom_authors": attr.string_list(
            default = [],
            doc = "SBOM author(s) (distinct from software producers)",
        ),
        "generation_context": attr.string(
            default = "",
            doc = "SBOM generation context: pre-build, build, post-build",
        ),
        "sbom_tools": attr.string_list(
            default = [],
            doc = "Additional SBOM generation tool names",
        ),
        "namespace": attr.string(
            default = "https://eclipse.dev/score",
            doc = "SBOM namespace URI",
        ),
        "exclude_patterns": attr.string_list(
            default = [
                "rules_rust",
                "rules_cc",
                "bazel_tools",
                "platforms",
                "bazel_skylib",
                "rules_python",
                "rules_proto",
                "protobuf",
                "local_config_",
                "remote_",
            ],
            doc = "External repo patterns to exclude (build tools)",
        ),
        "metadata_json": attr.label(
            mandatory = True,
            allow_single_file = [".json"],
            doc = "Metadata JSON file from sbom_metadata extension",
        ),
        "dep_module_files": attr.label_list(
            allow_files = True,
            default = [],
            doc = "MODULE.bazel files from dependency modules for automatic version extraction",
        ),
        "cargo_lockfile": attr.label(
            allow_single_file = True,
            doc = "Optional Cargo.lock file for automatic crate metadata extraction",
        ),
        "module_lockfiles": attr.label_list(
            allow_files = True,
            doc = "MODULE.bazel.lock files for crate metadata extraction (e.g., from score_crates and workspace)",
        ),
        "root_registry_cache": attr.label(allow_single_file = [".json"]),
        "registry_cache": attr.label(
            allow_single_file = [".json"],
            doc = "Downloaded source.json files, stored as URL-to-text JSON entries",
        ),
        "auto_registry_cache": attr.bool(
            default = True,
            doc = "Download registry metadata to read archive checksums",
        ),
        "python_lockfiles": attr.label_list(
            allow_files = True,
            default = [],
            doc = "pip-compile requirements lockfiles for Python metadata extraction",
        ),
        "java_files": attr.label_list(
            allow_files = True,
            default = [],
            doc = "Java/JAR files to inventory as file-level components",
        ),
        "auto_python_cache": attr.bool(
            default = True,
            doc = "Automatically collect Python package metadata from lockfiles",
        ),
        "cdxgen_sbom": attr.label(
            allow_single_file = [".json"],
            doc = "Optional CycloneDX JSON from cdxgen for C++ dependency enrichment",
        ),
        "auto_cdxgen": attr.bool(
            default = False,
            doc = "Automatically run cdxgen when no cdxgen_sbom is provided",
        ),
        "cdxgen_version": attr.string(
            default = "12.1.4",
            doc = "Pinned @cyclonedx/cdxgen npm version used when auto_cdxgen is enabled",
        ),
        "auto_crates_cache": attr.bool(
            default = True,
            doc = "Collect crate metadata when manifests or lockfiles are available",
        ),
        "_crates_cache_script": attr.label(
            default = "//scripts:generate_crates_metadata_cache_bin",
            executable = True,
            cfg = "exec",
        ),
        "_registry_cache_script": attr.label(
            default = "//scripts:generate_registry_metadata_cache_bin",
            executable = True,
            cfg = "exec",
        ),
        "_python_cache": attr.label(
            default = "//scripts:generate_python_metadata_cache",
            executable = True,
            cfg = "exec",
        ),
        "_generator": attr.label(
            default = "//internal/generator:sbom_generator",
            executable = True,
            cfg = "exec",
        ),
    },
    toolchains = ["@rules_nodejs//nodejs:toolchain_type"],
    doc = "Generates SBOM for specified targets in SPDX and CycloneDX formats",
)

def _sbom_export_impl(ctx):
    tool = ctx.executable._exporter
    executable = ctx.actions.declare_file(ctx.label.name + (".exe" if tool.extension == "exe" else ""))
    ctx.actions.symlink(output = executable, target_file = tool, is_executable = True)

    # Give each report a runfiles key independent of its Bazel package or repository.
    reports = {"_sbom_reports/" + f.basename: f for f in ctx.files.reports}
    runfiles = ctx.runfiles(root_symlinks = reports).merge(ctx.attr._exporter[DefaultInfo].default_runfiles)
    return [
        DefaultInfo(executable = executable, runfiles = runfiles),
        RunEnvironmentInfo(environment = {
            "SBOM_OUTPUT_DIR": ctx.attr.output_dir,
            "SBOM_REPORTS": json.encode(reports.keys()),
        }),
    ]

sbom_export = rule(
    implementation = _sbom_export_impl,
    executable = True,
    attrs = {
        "reports": attr.label(mandatory = True),
        "output_dir": attr.string(mandatory = True),
        "_exporter": attr.label(default = "//internal:export_sbom", executable = True, cfg = "exec"),
    },
)
