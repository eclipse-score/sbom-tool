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

"""Download verified registry metadata using Bazel's configured authentication."""

def _is_registry_source(url):
    parts = url.split("/")
    return len(parts) >= 5 and parts[-4] == "modules" and all(parts[-3:-1]) and parts[-1] == "source.json"

def _is_sha256(value):
    return type(value) == "string" and len(value) == 64 and not value.strip("0123456789abcdef")

def _sbom_registry_cache_impl(repository_ctx):
    # Resolve all labels before downloading to avoid repository-rule restarts.
    lockfiles = [repository_ctx.path(label) for label in repository_ctx.attr.module_lockfiles]
    sources = {}
    for lockfile in lockfiles:
        lock = json.decode(repository_ctx.read(lockfile))
        if type(lock) != "dict" or type(lock.get("registryFileHashes")) != "dict":
            fail("Registry lockfile must contain a registryFileHashes object: %s" % lockfile)
        for url, digest in lock["registryFileHashes"].items():
            if digest == "not found" or not _is_registry_source(url):
                continue
            authority = url.partition("://")[2].partition("/")[0]
            if "@" in authority:
                fail("Registry URLs must not contain credentials; use --credential_helper instead")
            if not _is_sha256(digest):
                fail("Invalid registry metadata SHA-256 in %s" % lockfile)
            if url in sources and sources[url] != digest:
                fail("Conflicting registry metadata hashes in supplied lockfiles")
            sources[url] = digest

    cache = {}
    for url in sorted(sources):
        repository_ctx.download(url, output = "source.json", sha256 = sources[url])
        cache[url] = repository_ctx.read("source.json")
        repository_ctx.delete("source.json")

    repository_ctx.file("registry_metadata.json", json.encode_indent(cache) + "\n")
    repository_ctx.file("BUILD.bazel", 'exports_files(["registry_metadata.json"], visibility = ["//visibility:public"])\n')

sbom_registry_cache = repository_rule(
    implementation = _sbom_registry_cache_impl,
    attrs = {
        "module_lockfiles": attr.label_list(
            allow_empty = False,
            allow_files = True,
            mandatory = True,
            doc = "Lockfiles recording source.json URLs and their SHA-256 hashes.",
        ),
    },
    doc = "Exports registry_metadata.json using credential-helper-aware, hash-verified Bazel downloads.",
)
