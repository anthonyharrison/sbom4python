# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import sys

from sbom4python.scanner import SBOMScanner


def test_process_pylock_includes_unversioned_vcs_package(tmp_path):
    pylock = tmp_path / "pylock.toml"
    pylock.write_text(
        'lock-version = "1.0"\n'
        'created-by = "pip"\n\n'
        "[[packages]]\n"
        'name = "six"\n\n'
        "[packages.vcs]\n"
        'type = "git"\n'
        'url = "https://github.com/benjaminp/six.git"\n'
        'requested-revision = "1.17.0"\n'
        'commit-id = "ebd9b3af90247b8858d415a05e96e9ee61e48d07"\n'
    )
    scanner = SBOMScanner(False, python_path=sys.executable)

    scanner.process_pylock(str(pylock))

    assert list(scanner.get_packages()) == [("six", None)]
