# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import sys

from sbom4python.scanner import SBOMScanner


def test_process_setup_py_preserves_dependencies_after_extra(tmp_path):
    setup_py = tmp_path / "setup.py"
    setup_py.write_text(
        "from setuptools import setup\n"
        "setup(\n"
        "    name='demo',\n"
        "    install_requires=[\n"
        "        'requests[socks]>=2.32.3',\n"
        "        'click>=8.1.7',\n"
        "        'typing_extensions>=4.12.2',\n"
        "    ],\n"
        ")\n"
    )
    scanner = SBOMScanner(False, python_path=sys.executable)

    scanner.process_setup_py(str(setup_py))

    assert sorted(scanner.get_packages()) == [
        ("click", None),
        ("requests", None),
        ("typing_extensions", None),
    ]


def test_process_setup_py_ignores_extras_in_pinned_dependency(tmp_path):
    setup_py = tmp_path / "setup.py"
    setup_py.write_text(
        "from setuptools import setup\n"
        "setup(\n"
        "    name='demo',\n"
        "    install_requires=['requests[socks]==2.32.3'],\n"
        ")\n"
    )
    scanner = SBOMScanner(False, python_path=sys.executable)

    scanner.process_setup_py(str(setup_py))

    assert sorted(scanner.get_packages()) == [("requests", "2.32.3")]


def test_process_setup_py_ignores_dynamic_only_dependency_list(tmp_path):
    setup_py = tmp_path / "setup.py"
    setup_py.write_text(
        "import os\n"
        "from setuptools import setup\n"
        "setup(\n"
        "    name='demo',\n"
        "    install_requires=[os.environ['DEMO_DEP']],\n"
        ")\n"
    )
    scanner = SBOMScanner(False, python_path=sys.executable)

    scanner.process_setup_py(str(setup_py))

    assert sorted(scanner.get_packages()) == []
