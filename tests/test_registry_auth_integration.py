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

"""Exercise Bazel credential helpers against a local registry."""

import base64
import hashlib
import io
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
MODULE = 'module(name = "auth_fixture", version = "1.0.0")\n'
SOURCE = "/modules/auth_fixture/1.0.0/source.json"
CONSUMER = f"""\
module(name = "consumer", version = "1.0.0")
bazel_dep(name = "score_sbom", version = "0.0.1")
local_path_override(module_name = "score_sbom", path = {json.dumps(str(ROOT))})
cache = use_repo_rule("@score_sbom//:registry.bzl", "sbom_registry_cache")
cache(name = "registry", module_lockfiles = ["//:registry.lock", "//:extra.lock"])
"""
DEPENDENCY = """\
bazel_dep(name = "auth_fixture", version = "1.0.0")
ext = use_extension("@score_sbom//:extensions.bzl", "sbom_metadata")
ext.license(name = "auth_fixture", license = "Apache-2.0")
use_repo(ext, "sbom_metadata")
"""
BUILD = """\
load("@score_sbom//:defs.bzl", "sbom")
filegroup(name = "dependency", srcs = ["@auth_fixture//:library"])
genrule(name = "cache", srcs = ["@registry//:registry_metadata.json"],
        outs = ["verified.json"], cmd = "cp $< $@")

sbom(name = "authenticated", targets = [":dependency"], auto_crates_cache = False,
     module_lockfiles = [":registry.lock"], registry_cache = "@registry//:registry_metadata.json")
sbom(name = "offline", targets = [":dependency"], auto_crates_cache = False,
     module_lockfiles = [":registry.lock"], registry_cache = ":offline.json")
sbom(name = "public", targets = [":dependency"], auto_crates_cache = False,
     module_lockfiles = [":registry.lock"])
"""


class TestAuthenticatedRegistry(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.workspace = self.root / "consumer"
        self.workspace.mkdir()
        shutil.copy(ROOT / ".bazelversion", self.workspace)
        self.authorization = "Bearer " + secrets.token_hex(16)
        self.credential = self.authorization
        self.requests = []
        self.public = False
        self.registry = self.start_registry()
        self.url = self.registry + SOURCE

        archive = io.BytesIO()
        with ZipFile(archive, "w") as package:
            package.writestr("MODULE.bazel", MODULE)
            package.writestr("payload.txt", "Synthetic dependency")
            package.writestr(
                "BUILD.bazel",
                'filegroup(name = "library", srcs = ["payload.txt"], visibility = ["//visibility:public"])',
            )
        digest = hashlib.sha256(archive.getvalue()).digest()
        self.archive_sha = digest.hex()
        self.source = json.dumps(
            {
                "url": self.registry + "/fixture.zip",
                "integrity": "sha256-" + base64.b64encode(digest).decode(),
            }
        )
        self.files = {
            "/bazel_registry.json": b"{}",
            "/modules/auth_fixture/1.0.0/MODULE.bazel": MODULE.encode(),
            "/fixture.zip": archive.getvalue(),
            SOURCE: self.source.encode(),
        }
        digest_hex = hashlib.sha256(self.files[SOURCE]).hexdigest()
        self.write_lock("registry.lock", {self.url: digest_hex})
        missing = self.registry + "/modules/missing/1.0.0/source.json"
        self.write_lock("extra.lock", {self.url: digest_hex, missing: "not found"})
        # Failure cases fetch only the cache, not the private dependency.
        self.write("MODULE.bazel", CONSUMER)
        self.write(
            "BUILD.bazel",
            'filegroup(name = "cache", srcs = ["@registry//:registry_metadata.json"])',
        )

    def start_registry(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(handler):
                valid = handler.headers.get("Authorization") == self.authorization
                self.requests.append((handler.path, valid))
                if handler.path not in self.files or not (valid or self.public):
                    handler.send_error(404)
                    return
                data = self.files[handler.path]
                handler.send_response(200)
                handler.send_header("Content-Length", str(len(data)))
                handler.end_headers()
                handler.wfile.write(data)

            def log_message(handler, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def write(self, name, text):
        (self.workspace / name).write_text(text, encoding="utf-8")

    def write_lock(self, name, hashes):
        self.write(name, json.dumps({"registryFileHashes": hashes}))

    def build(self, *targets, error=None, dependency=False):
        helper = self.root / "helper"
        options = []
        if dependency:
            options.extend(
                [f"--registry={self.registry}", "--registry=https://bcr.bazel.build"]
            )
        if self.credential:
            response = {"headers": {"Authorization": [self.credential]}}
            helper.write_text(
                f"#!{sys.executable}\nimport json, sys\njson.load(sys.stdin)\n"
                f"json.dump({response!r}, sys.stdout)\n",
                encoding="utf-8",
            )
            helper.chmod(0o700)
            options.append(f"--credential_helper=127.0.0.1={helper}")
        result = subprocess.run(
            [
                "bazel",
                "--ignore_all_rc_files",
                "--batch",
                f"--output_user_root={self.root / 'bazel'}",
                "build",
                "--repository_cache=",
                "--jobs=2",
                *options,
                *targets,
            ],
            cwd=self.workspace,
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        log = (result.stdout + result.stderr).replace(self.authorization, "<redacted>")
        if error:
            self.assertNotEqual(result.returncode, 0, log)
            self.assertRegex(log, error)
        else:
            self.assertEqual(result.returncode, 0, log)
        return log

    def test_authenticated_offline_and_public_sboms(self):
        self.write("MODULE.bazel", CONSUMER + DEPENDENCY)
        self.write("BUILD.bazel", BUILD)
        self.write("offline.json", json.dumps({self.url: self.source}))
        self.build("//:offline", dependency=True)
        self.assertIn((SOURCE, True), self.requests)
        self.assertIn(("/fixture.zip", True), self.requests)
        self.assert_archive_checksum("offline")

        self.requests.clear()
        self.build("//:authenticated", "//:cache", dependency=True)
        self.assertIn((SOURCE, True), self.requests)
        self.assertNotIn((SOURCE, False), self.requests)
        cache = self.read_output("verified.json")
        self.assertNotIn(self.authorization, json.dumps(cache))
        self.assertEqual(cache, {self.url: self.source})
        self.assert_archive_checksum("authenticated")

        self.public = True
        self.requests.clear()
        self.build("//:public", dependency=True)
        self.assertIn((SOURCE, False), self.requests)
        self.assert_archive_checksum("public")

    def test_rejects_url_credentials_before_download(self):
        url = self.url.replace("://", "://fixture-user:fixture-password@")
        digest = hashlib.sha256(self.files[SOURCE]).hexdigest()
        self.write_lock("extra.lock", {url: digest})
        log = self.build("//:cache", error="--credential_helper")
        self.assertNotIn("fixture-user", log)
        self.assertNotIn("fixture-password", log)
        self.assertFalse(any(path == SOURCE for path, _ in self.requests))

    def test_missing_registry_hashes(self):
        self.write("extra.lock", "{}")
        self.build("//:cache", error="must contain a registryFileHashes object")

    def test_empty_registry_hashes(self):
        self.write_lock("extra.lock", {})
        self.build("//:cache")
        self.assertIn((SOURCE, True), self.requests)

    def test_missing_credentials(self):
        self.credential = None
        self.build("//:cache", error="404")
        self.assertIn((SOURCE, False), self.requests)

    def test_invalid_credentials(self):
        self.credential = "Bearer invalid"
        self.build("//:cache", error="404")
        self.assertIn((SOURCE, False), self.requests)

    def test_changed_metadata(self):
        self.files[SOURCE] += b"\n"
        self.build("//:cache", error="[Cc]hecksum")
        self.assertIn((SOURCE, True), self.requests)

    def test_conflicting_lockfiles(self):
        self.write_lock("extra.lock", {self.url: "a" * 64})
        self.build("//:cache", error="Conflicting registry metadata hashes")
        self.assertFalse(any(path == SOURCE for path, _ in self.requests))

    def read_output(self, name):
        return json.loads(
            (self.workspace / "bazel-bin" / name).read_text(encoding="utf-8")
        )

    def assert_archive_checksum(self, name):
        spdx = self.read_output(f"{name}.spdx.json")
        cdx = self.read_output(f"{name}.cdx.json")
        package = next(p for p in spdx["packages"] if p["name"] == "auth_fixture")
        component = next(c for c in cdx["components"] if c["name"] == "auth_fixture")
        self.assertEqual(
            package["checksums"],
            [{"algorithm": "SHA256", "checksumValue": self.archive_sha}],
        )
        self.assertEqual(
            component["hashes"], [{"alg": "SHA-256", "content": self.archive_sha}]
        )


if __name__ == "__main__":
    unittest.main()
