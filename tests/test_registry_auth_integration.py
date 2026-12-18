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
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/registry_auth"
SOURCE = "/modules/auth_fixture/1.0.0/source.json"


class TestAuthenticatedRegistry(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.workspace = self.root / "consumer"
        (self.root / "score_sbom").symlink_to(ROOT, target_is_directory=True)
        shutil.copytree(FIXTURES / "cache_only", self.workspace)
        shutil.copy(ROOT / ".bazelversion", self.workspace)
        self.authorization = "Bearer " + secrets.token_hex(16)
        self.credential = self.authorization
        self.requests = []
        self.public = False
        self.registry = self.start_registry()
        self.url = self.registry + SOURCE

        archive = io.BytesIO()
        dependency = FIXTURES / "dependency"
        with ZipFile(archive, "w") as package:
            for path in sorted(dependency.iterdir()):
                package.write(path, path.name)
        digest = hashlib.sha256(archive.getvalue()).digest()
        self.archive_sha = digest.hex()
        self.source = json.dumps(
            {
                "url": self.registry + "/fixture.zip",
                "integrity": "sha256-" + base64.b64encode(digest).decode(),
            }
        )
        self.files = {
            "/bazel_registry.json": (FIXTURES / "bazel_registry.json").read_bytes(),
            "/modules/auth_fixture/1.0.0/MODULE.bazel": (
                dependency / "MODULE.bazel"
            ).read_bytes(),
            "/fixture.zip": archive.getvalue(),
            SOURCE: self.source.encode(),
        }
        digest_hex = hashlib.sha256(self.files[SOURCE]).hexdigest()
        self.write_lock("registry.lock", {self.url: digest_hex})
        missing = self.registry + "/modules/missing/1.0.0/source.json"
        self.write_lock("extra.lock", {self.url: digest_hex, missing: "not found"})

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
            shutil.copyfile(FIXTURES / "credential_helper.py", helper)
            (self.root / "credential").write_text(self.credential, encoding="utf-8")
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

    def test_root_lockfile_uses_bazel_without_cache_setup(self):
        shutil.copytree(FIXTURES / "automatic", self.workspace, dirs_exist_ok=True)
        # Let Bazel populate the consumer's real lockfile first.
        self.build("//:dependency", dependency=True)
        # Bazel can re-fetch SOURCE for dependency resolution. Only the SBOM
        # downloader would request this extra entry from the on-disk lockfile.
        lock_path = self.workspace / "MODULE.bazel.lock"
        original = lock_path.read_text(encoding="utf-8")
        lock = json.loads(original)
        unused = "/modules/unused/1.0.0/source.json"
        lock["registryFileHashes"][self.registry + unused] = "a" * 64
        self.write("MODULE.bazel.lock", json.dumps(lock))
        self.build("//:disabled", "--lockfile_mode=off", dependency=True)
        self.assertFalse(any(path == unused for path, _ in self.requests))

        self.write("MODULE.bazel.lock", original)
        self.requests.clear()
        self.build("//:automatic", dependency=True)
        self.assertIn((SOURCE, True), self.requests)
        self.assertNotIn((SOURCE, False), self.requests)
        self.assert_archive_checksum("automatic")
        cache = self.read_output("automatic_registry_metadata.json")
        self.assertEqual(cache[self.url], self.source)

        # A supplied cache must win even if the automatic cache is available.
        del cache[self.url]
        self.write("offline.json", json.dumps(cache))
        self.build("//:supplied", dependency=True, error="missing selected source")

    def test_authenticated_offline_and_public_sboms(self):
        shutil.copytree(FIXTURES / "explicit", self.workspace, dirs_exist_ok=True)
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
