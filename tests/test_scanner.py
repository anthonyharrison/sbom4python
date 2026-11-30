# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import sys

from sbom4python.scanner import SBOMScanner


def test_extract_package_name_preserves_valid_name_characters():
    scanner = SBOMScanner(False, python_path=sys.executable)

    assert scanner._extract_package_name("zope.interface") == "zope.interface"
    assert scanner._extract_package_name("tldextract<6.0.0,>=5.0.0") == "tldextract"
    assert (
        scanner._extract_package_name("django-extra-views>=0.16.0")
        == "django-extra-views"
    )


def test_extract_package_name_ignores_only_optional_extra_marker():
    scanner = SBOMScanner(False, python_path=sys.executable)

    assert scanner._extract_package_name('pytest; extra == "test"') == ""


def test_unpinned_requirements_preserve_dotted_and_extra_names(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("ruamel.yaml>=0.18.6\ndjango-extra-views>=0.16.0\n")
    scanner = SBOMScanner(False, python_path=sys.executable)

    scanner.process_requirements_file(str(requirements))

    assert list(scanner.get_packages()) == [
        ("ruamel.yaml", None),
        ("django-extra-views", None),
    ]
