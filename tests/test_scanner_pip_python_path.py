# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import sys

from sbom4python.scanner import SBOMScanner


def test_run_pip_cmd_without_python_path(monkeypatch):
    scanner = SBOMScanner(False)
    commands = []
    monkeypatch.setattr(
        scanner, "run_program", lambda params: commands.append(list(params)) or []
    )

    scanner.run_pip_cmd(("show", "requests"))

    assert scanner.python_path is None
    assert commands == [["pip", "show", "requests"]]


def test_run_pip_cmd_with_python_path(monkeypatch):
    scanner = SBOMScanner(False, python_path=sys.executable)
    commands = []
    monkeypatch.setattr(
        scanner, "run_program", lambda params: commands.append(list(params)) or []
    )

    scanner.run_pip_cmd(("show", "requests"))

    assert commands == [["pip", "--python", sys.executable, "show", "requests"]]
