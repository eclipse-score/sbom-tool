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

"""Public API for SBOM generation.

This module provides the sbom() macro, which is the main entry point for
generating Software Bill of Materials for Bazel targets.

Example usage:
    load("@score_sbom//:defs.bzl", "sbom")

    sbom(
        name = "product_sbom",
        targets = [
            "//feature_showcase/rust:orch_per_example",
            "//feature_showcase/rust:kyron_example",
        ],
        component_version = "1.0.0",
    )
"""

load("//internal:rules.bzl", "sbom_export", "sbom_rule")

def sbom(
        name,
        targets,
        metadata_json = "@sbom_metadata//:metadata.json",
        dep_module_files = None,
        cdxgen_sbom = None,
        auto_cdxgen = False,
        cargo_lockfile = None,
        module_lockfiles = None,
        python_lockfiles = None,
        java_files = None,
        testonly = False,
        auto_python_cache = True,
        auto_crates_cache = True,
        output_formats = ["spdx", "cyclonedx"],
        producer_name = "Eclipse Foundation",
        producer_url = "https://projects.eclipse.org/projects/automotive.score",
        component_name = None,
        component_version = None,
        component_license = None,
        sbom_authors = None,
        generation_context = None,
        sbom_tools = None,
        namespace = None,
        exclude_patterns = None,
        cdxgen_version = "12.1.4",
        registry_cache = None,
        auto_registry_cache = True,
        output_dir = None,
        **kwargs):
    """Generates SBOM for specified targets.

    This macro creates an SBOM (Software Bill of Materials) for the specified
    targets, traversing their transitive dependencies and generating output
    in SPDX 2.3 and/or CycloneDX 1.6 format.

    License metadata is collected automatically:
    - Rust crates: from crates_metadata.json cache (bundled with tooling)
    - C++ deps: from cpp_metadata.json cache (bundled with tooling)
    - Bazel modules: version/PURL auto-extracted from module graph

    Prerequisites:
        In your MODULE.bazel, you must enable the sbom_metadata extension:
        ```
        sbom_ext = use_extension("@score_tooling//sbom:extensions.bzl", "sbom_metadata")
        use_repo(sbom_ext, "sbom_metadata")
        ```

    Args:
        name: Rule name, also used as output filename prefix
        targets: List of targets to include in SBOM
        metadata_json: Label to the metadata.json file from sbom_metadata extension
        dep_module_files: MODULE.bazel files from dependency modules for automatic version extraction
        cdxgen_sbom: Optional label to CycloneDX JSON from cdxgen for C++ enrichment
        auto_cdxgen: Run cdxgen automatically when no cdxgen_sbom is provided
        cdxgen_version: Pinned @cyclonedx/cdxgen npm version for auto_cdxgen
        cargo_lockfile: Optional Cargo.lock for crates metadata cache generation
        module_lockfiles: MODULE.bazel.lock files for crate metadata extraction (e.g., from score_crates and workspace)
        python_lockfiles: pip-compile requirements lockfiles for Python package metadata.
        java_files: Java/JAR files to inventory as file-level components.
        auto_python_cache: Run Python metadata collection when python_lockfiles are provided
        auto_crates_cache: Collect crate metadata when manifests or lockfiles are available
        registry_cache: Previously downloaded registry metadata for offline builds
        auto_registry_cache: Download metadata with Bazel for the root lockfile alone,
            or with Python for other lockfile lists.
        output_formats: List of formats to generate ("spdx", "cyclonedx")
        output_dir: Optional destination for `bazel run :<name>_export`.
            Relative paths are resolved from the consumer's workspace root.
        producer_name: SBOM producer organization name
        producer_url: URL of the SBOM producer organisation. When this is a
            ``https://github.com/<owner>`` URL, the ``<owner>`` segment is
            also used as the GitHub namespace in the root component's
            ``pkg:github/…`` PURL (CycloneDX only). For non-GitHub URLs the
            PURL namespace falls back to ``eclipse-score``.
        component_name: Main component name (defaults to rule name)
        component_version: Component version string
        component_license: SPDX license for the main component
        namespace: SBOM namespace URI (defaults to https://eclipse.dev/score)
        exclude_patterns: Repo patterns to exclude (e.g., build tools)
        **kwargs: Additional arguments passed to the underlying rule

    Outputs:
        {name}.spdx.json - SPDX 2.3 format (if "spdx" in output_formats)
        {name}.cdx.json - CycloneDX 1.6 format (if "cyclonedx" in output_formats)

    Example:
        # Single target SBOM
        sbom(
            name = "my_app_sbom",
            targets = ["//src:my_app"],
            component_version = "1.0.0",
        )

        # Multi-target SBOM
        sbom(
            name = "product_sbom",
            targets = [
                "//feature_showcase/rust:orch_per_example",
                "//feature_showcase/rust:kyron_example",
            ],
            component_name = "score_reference_integration",
            component_version = "0.5.0-beta",
        )
    """
    default_exclude_patterns = [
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
    ]

    all_exclude_patterns = list(default_exclude_patterns)
    if exclude_patterns:
        for p in exclude_patterns:
            if p not in all_exclude_patterns:
                all_exclude_patterns.append(p)

    # Only reference the repository when needed: even an unused label attribute
    # would trigger downloads for offline builds.
    root_cache = None
    if (auto_registry_cache == True and registry_cache == None and
        type(module_lockfiles) in ("list", "tuple") and len(module_lockfiles) == 1 and
        native.package_relative_label(module_lockfiles[0]) == Label("@@//:MODULE.bazel.lock")):
        root_cache = Label("@sbom_root_registry//:registry_metadata.json")

    sbom_rule(
        name = name,
        targets = targets,
        metadata_json = metadata_json,
        dep_module_files = dep_module_files if dep_module_files else [],
        cdxgen_sbom = cdxgen_sbom,
        auto_cdxgen = auto_cdxgen,
        cdxgen_version = cdxgen_version,
        cargo_lockfile = cargo_lockfile,
        module_lockfiles = module_lockfiles if module_lockfiles else [],
        python_lockfiles = python_lockfiles if python_lockfiles else [],
        java_files = java_files if java_files else [],
        testonly = testonly,
        auto_python_cache = auto_python_cache,
        auto_crates_cache = auto_crates_cache,
        registry_cache = registry_cache,
        root_registry_cache = root_cache,
        auto_registry_cache = auto_registry_cache,
        output_formats = output_formats,
        producer_name = producer_name,
        producer_url = producer_url,
        component_name = component_name if component_name else name,
        component_version = component_version if component_version else "",
        component_license = component_license if component_license else "",
        sbom_authors = sbom_authors if sbom_authors else [],
        generation_context = generation_context if generation_context else "",
        sbom_tools = sbom_tools if sbom_tools else [],
        namespace = namespace if namespace else "https://eclipse.dev/score",
        exclude_patterns = all_exclude_patterns,
        **kwargs
    )

    if output_dir:
        sbom_export(
            name = name + "_export",
            reports = ":" + name,
            output_dir = output_dir,
            testonly = testonly,
            **{k: kwargs[k] for k in ["visibility", "tags", "target_compatible_with"] if k in kwargs}
        )
