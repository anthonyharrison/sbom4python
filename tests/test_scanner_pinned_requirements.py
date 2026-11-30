# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import sys

from sbom4python.scanner import SBOMScanner


def test_pinned_requirement_strips_extras_and_hash_option(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "urllib3[socks]==2.2.3 "
        "--hash=sha256:e7d814a81dad81e6caf2ec9fdedb284ecc9c73076b62654547cc64ccdcae"
        "26e9\n"
    )
    scanner = SBOMScanner(False, python_path=sys.executable)

    scanner.process_requirements_file(str(requirements))

    assert list(scanner.get_packages()) == [("urllib3", "2.2.3")]
