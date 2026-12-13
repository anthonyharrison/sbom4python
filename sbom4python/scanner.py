# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import ast
import configparser
import os
import pathlib
import platform
import re
import string
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Iterable

if sys.version_info >= (3, 11):
    import tomllib as toml
else:
    import toml

if sys.version_info >= (3, 10):
    from importlib import metadata as importlib_metadata
else:
    import importlib_metadata

from lib4package.metadata import Metadata
from lib4sbom.data.document import SBOMDocument
from lib4sbom.data.file import SBOMFile
from lib4sbom.data.package import SBOMPackage
from lib4sbom.data.relationship import SBOMRelationship
from lib4sbom.license import LicenseScanner
from lib4sbom.utils import format_supplier
from sbom4files.filescanner import FileScanner


class SBOMScanner:
    """
    Simple SBOM Generator for Python module.
    """

    def __init__(
        self,
        debug,
        include_file=False,
        exclude_license=False,
        lifecycle="build",
        include_service=False,
        use_pip=False,
        python_path: str = None,
    ):
        self.record = []
        self.debug = debug
        self.include_file = include_file
        self.include_license = exclude_license
        self.include_service = include_service
        self.sbom_file = SBOMFile()
        self.sbom_package = SBOMPackage()
        self.sbom_relationship = SBOMRelationship()
        self.sbom_document = SBOMDocument()
        self.file_scanner = FileScanner()
        self.license = LicenseScanner()
        self.sbom_files = {}
        self.sbom_packages = {}
        self.sbom_relationships = []
        self.parent = "NOT_DEFINED"
        self.package_metadata = Metadata("python", debug=self.debug)
        self.python_version = platform.python_version()
        self.set_lifecycle(lifecycle)
        self.metadata = {}
        self.use_pip = use_pip
        self.python_path = (
            pathlib.Path(python_path).expanduser() if python_path else None
        )

    def set_parent(self, module):
        self.parent = f"Python-{module}"

    def run_pip_cmd(self, params: Iterable[str]):
        cmd = ["pip"]
        if self.python_path is not None and self.python_path.exists():
            cmd.extend(("--python", str(self.python_path)))

        cmd.extend(params)
        return self.run_program(cmd)

    def run_program(self, params: Iterable[str]):
        res = subprocess.run(list(params), capture_output=True, text=True)
        return res.stdout.splitlines()

    def set_lifecycle(self, lifecycle):
        self.sbom_document.set_value("lifecycle", lifecycle)

    def _create_file(self, filename):
        self.sbom_file.initialise()
        self.sbom_file.set_name(filename.name)
        self.sbom_file.set_filetype("BINARY")
        self.sbom_file.set_comment(f"File location: {str(filename)}")
        # Checksum file
        (
            file_hash_1,
            file_hash_256,
            file_hash_512,
        ) = self.file_scanner._generate_checksum(str(filename))
        self.sbom_file.set_checksum("SHA1", file_hash_1)
        self.sbom_file.set_checksum("SHA256", file_hash_256)
        self.sbom_file.set_checksum("SHA512", file_hash_512)
        # Store package data
        self.sbom_files[(self.sbom_file.get_name(),)] = self.sbom_file.get_file()
        return self.sbom_file.get_name(), self.sbom_file.get_value("id")

    def _create_package(self, package, version, parent="-", requirements=None):
        self.sbom_package.initialise()
        offline = False
        try:
            self.package_metadata.get_package(package, version)
        except Exception as ex:
            offline = True
            if self.debug:
                print(f"[ERROR] Unable to retrieve metadata for {package} - {ex}")
        self.sbom_package.set_name(package)
        self.sbom_package.set_property("language", "Python")
        self.sbom_package.set_property("python_version", self.python_version)
        if version is not None:
            self.sbom_package.set_version(version)
            if not offline:
                # External metadata may lag releases
                self.sbom_package.set_value(
                    "release_date", self.package_metadata.get_latest_release_time()
                )
        if requirements is not None:
            self.sbom_package.set_evidence(os.path.abspath(requirements))
        if parent == "-":
            self.sbom_package.set_type("application")
        self.sbom_package.set_filesanalysis(self.include_file)
        # Get package metadata
        if len(self.metadata) > 0:
            license_information = self.get("License")
            supplier = self.get("Author") + " " + self.get("Author-email")
            home_page = self.get("Home-page")
            summary = self.get("Summary")
        elif not offline:
            license_information = self.package_metadata.get_license()
            # Supplier info
            supplier = self.package_metadata.get_originator()
            if supplier is None:
                supplier = ""
            home_page = self.package_metadata.get_homepage()
            if home_page is None:
                home_page = ""
            summary = self.package_metadata.get_description()
            if summary is None:
                summary = ""
        else:
            license_information = ""
            supplier = ""
            home_page = ""
            summary = ""
        license = self.license.find_license(license_information)
        # Report license as reported by metadata. If not valid SPDX, report NOASSERTION
        if license != license_information:
            self.sbom_package.set_licensedeclared("NOASSERTION")
        else:
            self.sbom_package.set_licensedeclared(license)
        # Report license if valid SPDX identifier
        self.sbom_package.set_licenseconcluded(license)
        # Add comment if metadata license was modified
        license_comment = ""
        if len(license_information) > 0 and license != license_information:
            license_comment = f"{package} declares {license_information} which is not currently a valid SPDX License identifier or expression."
        # Report if license is deprecated
        if self.license.deprecated(license):
            deprecated_comment = f"{license} is now deprecated."
            if len(license_comment) > 0:
                license_comment = f"{license_comment} {deprecated_comment}"
            else:
                license_comment = deprecated_comment
        if len(license_comment) > 0:
            self.sbom_package.set_licensecomments(license_comment)
        if len(supplier.split()) > 3:
            self.sbom_package.set_supplier(
                "Organization", format_supplier(supplier)
            )
        elif len(supplier) > 1:
            self.sbom_package.set_supplier("Person", format_supplier(supplier))
        else:
            self.sbom_package.set_supplier("UNKNOWN", "NOASSERTION")
        if home_page != "":
            self.sbom_package.set_homepage(home_page)
        if summary != "":
            self.sbom_package.set_summary(summary)
        if self.metadata.get("Project-URL") is not None:
            # Extra references
            # Normalisation of labels
            chars_to_remove = string.punctuation + string.whitespace
            removal_map = str.maketrans("", "", chars_to_remove)
            # Various synonyms of project URLs
            categories = {
                "docs": "documentation",
                "source": "vcs",
                "repository": "vcs",
                "sourcecode": "vcs",
                "github": "vcs",
                "githubrepo": "vcs",
                "gitlab": "vcs",
                "bitbucket": "vcs",
                "git": "vcs",
                "sourceforge": "vcs",
                "svn": "vcs",
                "code": "vcs",
                "changelog": "log",
                "changes": "log",
                "docschangelog": "log",
                "whatsnew": "log",
                "issues": "issue-tracker",
                "bug": "issue-tracker",
                "bugs": "issue-tracker",
                "bugreports": "issue-tracker",
                "bugtracker": "issue-tracker",
                "issuetracker": "issue-tracker",
                "tracker": "issue-tracker",
                "githubissues": "issue-tracker",
                "mailinglist": "mailing-list",
                "mailinglists": "mailing-list",
                "sourcedistribution": "source-distribution",
                "ci": "build-system",
                "cigithub": "build-system",
                "cigithubactions": "build-system",
                "buildsystem": "build-systen",
                "releasenotes": "release-notes",
                "release": "release-notes",
                "releases": "release-notes",
                "twitter": "social",
                "discord": "social",
                "home": "home-page",
                "homepage": "home-page",
                "githubhomepage": "home-page",
            }
            for ref in self.metadata.get("Project-URL"):
                category = ref.split(", ")[0].translate(removal_map).lower()
                locator = ref.split(", ")[1]
                # See if synonymn
                if categories.get(category) is not None:
                    if self.debug:
                        print(
                            f"Updating category from {category} to {categories[category]}"
                        )
                    category = categories[category]
                if category == "home-page":
                    self.sbom_package.set_homepage(locator)
                else:
                    self.sbom_package.set_externalreference("OTHER", category, locator)
        if self.metadata.get("Download-URL") is None:
            if version is None:
                self.sbom_package.set_downloadlocation(
                    f"https://pypi.org/project/{package}/#files"
                )
            else:
                self.sbom_package.set_downloadlocation(
                    f"https://pypi.org/project/{package}/{version}/#files"
                )
        else:
            self.sbom_package.set_downloadlocation(self.metadata.get("Download-URL"))
        # External references
        if version is not None:
            self.sbom_package.set_purl(f"pkg:pypi/{package}@{version}")
        else:
            self.sbom_package.set_purl(f"pkg:pypi/{package}")
        if len(supplier) > 1:
            component_supplier = format_supplier(supplier, include_email=False)
            if version is not None:
                cpe_version = version.replace(":", "\\:")
            else:
                cpe_version = ""
            self.sbom_package.set_cpe(
                f"cpe:2.3:a:{component_supplier.replace(' ', '_').lower()}:{package}:{cpe_version}:*:*:*:*:*:*:*"
            )
        checksum, checksum_algorithm = self.package_metadata.get_checksum(
            version=version
        )
        if checksum is not None:
            self.sbom_package.set_checksum(checksum_algorithm, checksum)
        # Copyright
        self.sbom_package.set_copyrighttext("NOASSERTION")
        # Store package data
        self.sbom_packages[
            (
                self.sbom_package.get_name(),
                self.sbom_package.get_value("version"),
            )
        ] = self.sbom_package.get_package()

    def _create_relationship(self, package, parent="-"):
        self.sbom_relationship.initialise()
        if parent != "-":
            self.sbom_relationship.set_relationship(
                parent.lower(), "DEPENDS_ON", package
            )
        else:
            self.sbom_relationship.set_relationship(self.parent, "DESCRIBES", package)
        self.sbom_relationships.append(self.sbom_relationship.get_relationship())

    def analyze_code(self, filename):
        """Analyzes Python code for potential external service interactions.

        Args:
            filename: The Python source file.

        Returns:
            A list of potential external service interactions.
        """
        potential_external_services = []
        modules = ["requests", "urllib", "httplib2"]
        potential_endpoint = []
        try:
            with open(filename, "r", errors="replace") as f:
                source_code = f.read()
            tree = ast.parse(source_code)

            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute):
                    # Check for function calls on http libraries like requests or urllib
                    if (
                        isinstance(node.value, ast.Name)
                        and (node.value.id in modules)
                        and node.attr in ["get", "post", "put", "delete"]
                    ):
                        if [
                            node.value.id,
                            node.attr,
                        ] not in potential_external_services:
                            potential_external_services.append(
                                [node.value.id, node.attr]
                            )
                elif isinstance(node, ast.Constant):
                    if node.value is not None:
                        constant = str(node.value)
                        if (
                            constant.startswith("http")
                            and "//" in constant
                            and len(constant) > 8
                        ):
                            # print (filename, constant)
                            potential_endpoint.append(constant)
        except FileNotFoundError:
            print(f"[ERROR] {filename} not found")
        except SyntaxError:
            # print(f"[ERROR] Unable to process {filename}.")
            pass
        if len(potential_external_services) > 0 and len(potential_endpoint) > 0:
            if self.debug:
                print(f"Potential endpoint in {filename}")
                for i in potential_endpoint:
                    print(i)
                for i in potential_external_services:
                    print(i)

            return potential_endpoint
        else:
            return []

    def _extract_package_name(self, requirement_string):
        requirement, _, markers = requirement_string.partition(";")
        # Ignore dependencies which only apply to an optional extra.
        if "extra" in markers:
            return ""

        requirement = requirement.strip()
        for i, char in enumerate(requirement):
            # Package names only contain alphanumeric characters, dots, hyphens and underscores.
            if not char.isalnum() and char not in [".", "-", "_"]:
                return requirement[:i]
        return requirement

    def _extract_package_names(self, requirements_list):
        return [self._extract_package_name(req) for req in requirements_list]

    def _getpackage_metadata(self, module):
        metadata = {}
        if self.use_pip:
            out = self.run_pip_cmd(("show", module))
            for line in out:
                entry = line.split(":")
                # If: this line contain an non-empty entry delimited by ':'
                if (len(entry) == 2) and (entry[1] and not (entry[1].isspace())):
                    # Store all data after keyword
                    metadata[entry[0]] = (
                        line.split(f"{entry[0]}:", 1)[1].strip().rstrip("\n")
                    )
                elif len(entry) > 2:
                    # Likely to include URL
                    metadata[entry[0]] = (
                        line.split(f"{entry[0]}:", 1)[1].strip().rstrip("\n")
                    )
        else:
            try:
                if self.debug:
                    print(f"Retrieve metadata for {module}")
                package_data = importlib_metadata.metadata(module)
            except importlib_metadata.PackageNotFoundError:
                if self.debug:
                    print(f"Package Not Found : {module}")
                package_data = []
            if len(package_data) == 0:
                if self.debug:
                    print(f"Unable to retrieve metadata for {module}")
                return metadata
            package_metadata = dict(package_data)
            if self.debug:
                print(f"Package metadata for {module}")
                for key, value in package_metadata.items():
                    print(key, value)
            # Store subset of metadata (same as pip show <module>)
            for attribute in [
                "Name",
                "Version",
                "Summary",
                "Home-page",
                "Author",
                "Author-email",
                "License",
                "Download-URL",
            ]:
                if package_metadata.get(attribute) is not None:
                    metadata[attribute] = package_metadata[attribute]
            # License-Expresssion is preferred to License
            if package_metadata.get("License-Expression") is not None:
                metadata["License"] = package_metadata["License-Expression"]
            # Project-URL (multiple)
            if package_metadata.get("Project-URL"):
                metadata["Project-URL"] = package_data.get_all("Project-URL")
            # Requires-Dist (multiple)
            if package_metadata.get("Requires-Dist"):
                requires = package_data.get_all("Requires-Dist")
            else:
                requires = None
            # Use classifier if no license
            if metadata.get("License") is not None:
                if metadata["License"] == "UNKNOWN":
                    metadata["License"] = None
                elif "see license" in metadata["License"].lower():
                    # If license has text similar to 'see license file', reset
                    metadata["License"] = None
            if (
                metadata.get("License") is None
                and package_metadata.get("Classifier") is not None
            ):
                for i in package_data.get_all("Classifier"):
                    if i.startswith("License"):
                        # Extract license from classifier
                        license_name = i.split("::")[-1].strip()
                        if metadata.get("License") is None:
                            metadata["License"] = license_name
                        else:
                            metadata[
                                "License"
                            ] = f'{metadata["License"]} AND {license_name}'
            # Extract dependencies (if any)
            if requires is not None:
                # Find dependent packages
                if self.debug:
                    print(f"Dependencies for {module} - {requires}")

                package_names = self._extract_package_names(requires)

                package_dependendents = ""
                for name in package_names:
                    # Ignore extra packages
                    if len(name) > 0:
                        package_dependendents = (
                            package_dependendents + name.split(" ")[0] + ", "
                        )
                # Remove extra punctuation
                metadata["Requires"] = package_dependendents[:-2]
            else:
                metadata["Requires"] = ""
        if self.debug:
            print(f"Metadata for {module} - {metadata}")
        return metadata

    def process_module(self, module, parent="-"):
        if self.debug:
            print(f"Process Module {module}")
        self.metadata = self._getpackage_metadata(module.strip())
        # If module not found, no metadata returned
        if len(self.metadata) > 0:
            package = self.get("Name").lower().replace("_", "-")
            version = self.get("Version")
            if (package, version) in self.sbom_packages:
                if self.debug:
                    print(f"Already processed {package} {version}")
                # Prevent metadata being reprocessed
                self.metadata = {}
            else:
                self._create_package(package, version, parent)
            self._create_relationship(package, parent)
            try:
                files = importlib_metadata.files(module.strip())
            except importlib_metadata.PackageNotFoundError:
                # Shouldn't happen
                return len(self.metadata) > 0
            for file_obj in files:
                full_path = Path(file_obj.locate())
                if not full_path.is_file():
                    continue
                if full_path.suffix in [".so", ".dll", ".dylib"]:
                    # Create element
                    binary_name, binary_id = self._create_file(full_path)
                    # Add relationship
                    self.sbom_relationship.initialise()
                    self.sbom_relationship.set_relationship(
                        package, "CONTAINS", binary_name
                    )
                    self.sbom_relationship.set_relationship_id(
                        self.sbom_package.get_value("id"),
                        binary_id,
                    )
                    self.sbom_relationship.set_target_type("file")
                    self.sbom_relationships.append(
                        self.sbom_relationship.get_relationship()
                    )
            if self.include_file:
                package = self.get("Name").lower().replace("-", "_")
                directory_location = f'{self.get("Location")}/{package}'
                file_dir = pathlib.Path(directory_location)
                if self.debug:
                    print(f"Directory for {package}: {file_dir}")
                if file_dir.exists():
                    filtered = [x for x in file_dir.glob("**/*")]
                else:
                    # Module is only a single file
                    filtered = [pathlib.Path(f'{self.get("Location")}/{package}')]
                if self.debug:
                    print(f"Filenames: {filtered}")
                for entry in filtered:
                    # Ignore compiled code
                    if str(entry).endswith(".pyc"):
                        continue
                    if self.debug:
                        print(f"Analyse file in {entry}")
                    if self.include_service:
                        external_services = self.analyze_code(entry)
                        if len(external_services) > 0:
                            print(f"External services in {entry}")

                    if self.file_scanner.scan_file(entry):
                        self.sbom_files[
                            self.file_scanner.get_name()
                        ] = self.file_scanner.get_file()
                        # Add relationship
                        self.sbom_relationship.initialise()
                        self.sbom_relationship.set_relationship(
                            package, "CONTAINS", self.file_scanner.get_name()
                        )
                        self.sbom_relationship.set_relationship_id(
                            self.sbom_package.get_value("id"),
                            self.file_scanner.get_value("id"),
                        )
                        self.sbom_relationship.set_target_type("file")
                        self.sbom_relationships.append(
                            self.sbom_relationship.get_relationship()
                        )
        elif self.debug:
            print(f"Module {module} not found")
        return len(self.metadata) > 0

    def get(self, attribute):
        if self.metadata.get(attribute) is not None:
            return self.metadata.get(attribute, "").lstrip()
        return ""

    def get_files(self):
        return self.sbom_files

    def get_packages(self):
        return self.sbom_packages

    def get_relationships(self):
        if self.debug:
            print(self.sbom_relationships)
        return self.sbom_relationships

    def get_document(self):
        return self.sbom_document.get_document()

    def get_parent(self):
        return self.parent

    def analyze(self, parent, dependencies):
        if len(dependencies) == 0:
            return
        else:
            for r in dependencies.split(","):
                if self.process_module(r, parent):
                    self.analyze(r.strip(), self.get("Requires"))

    def process_python_module(self, module_name):
        self.set_parent(module_name)
        if self.process_module(module_name):
            self.analyze(self.get("Name"), self.get("Requires"))

    def _get_installed_modules(self):
        modules = []
        if self.use_pip:
            out = self.run_pip_cmd(("list",))
            if len(out) > 0:
                # Ignore headers in output stream
                for m in out[2:]:
                    modules.append(m.split(" ")[0])
        else:
            installed_packages_info = importlib_metadata.distributions()
            # modules = sorted(
            #     [p.metadata["Name"].lower() for p in installed_packages_info]
            # )
            modules = sorted([p.metadata["Name"] for p in installed_packages_info])
        if self.debug:
            print(modules)
        return modules

    def process_system(self):
        modules = self._get_installed_modules()
        self.set_parent("system")
        for module_name in modules:
            if self.process_module(module_name):
                self.analyze(self.get("Name"), self.get("Requires"))

    def process_requirements(self, filename):
        if filename.endswith(".toml"):
            # Could be a pyproject or pylock file
            self.process_pyproject(filename)
            self.process_pylock(filename)
        elif filename.endswith(".cfg"):
            self.process_setup_cfg(filename)
        elif filename.endswith(".py"):
            self.process_setup_py(filename)
        elif filename.endswith(".txt"):
            self.process_requirements_file(filename)
        elif filename.endswith(".lock"):
            self.process_uvlock_file(filename)
        elif self.debug:
            print(f"Unable to process requirements file {filename}")

    def _process_requirement_dependency(self, dependency, filename):
        dependency = dependency.split("#")[0].strip()
        if len(dependency) > 0:
            # Ignore anything after ; e.g. python_version<"3.8"
            element = dependency.strip().split(";")[0]
            # Check for pinned dependency
            component = element.split("==")
            if len(component) == 2:
                # Package and version found; extras and pip options are not part of either value.
                package = component[0].split("[", 1)[0].strip()
                version = component[1].strip().split()[0]
                if self.debug:
                    print(f"Processing {package} version {version}")
            else:
                # Not pinned version
                package = self._extract_package_name(element.split(" ")[0])
                version = None
                if self.debug:
                    print(f"Processing {package}")
            self._create_package(package, version, requirements=filename)
            self._create_relationship(package)

    def process_requirements_file(self, filename):
        # Process a requirements.txt file
        if len(filename) > 0:
            # Check file exists
            filePath = pathlib.Path(filename)
            # Check path exists and is a valid file
            if filePath.exists() and filePath.is_file():
                with open(filename) as dir_file:
                    lines = dir_file.readlines()
                self.set_lifecycle("pre-build")
                self.set_parent(filename)
                for line in lines:
                    self._process_requirement_dependency(line, filename)

    def process_pyproject(self, filename):
        # Process pyproject.toml file
        if len(filename) > 0:
            # Check file exists
            filePath = pathlib.Path(filename)
            # Check path exists and is a valid file
            if filePath.exists() and filePath.is_file():
                with open(filename, "rb") as file:
                    pyproject_data = toml.load(file)
                    if "project" in pyproject_data:
                        if "dependencies" in pyproject_data["project"]:
                            dependencies = pyproject_data["project"]["dependencies"]
                            if self.debug:
                                print(dependencies)
                            self.set_lifecycle("pre-build")
                            self.set_parent(filename)
                            for dependency in dependencies:
                                self._process_requirement_dependency(
                                    dependency, filename
                                )

    def process_setup_cfg(self, filename):
        # Process setup.cfg file
        if len(filename) > 0:
            # Check file exists
            filePath = pathlib.Path(filename)
            # Check path exists and is a valid file
            if filePath.exists() and filePath.is_file():
                config = configparser.ConfigParser()
                config.read(filename)
                if "options" in config.sections():
                    if "install_requires" in config["options"]:
                        dependencies = config["options"]["install_requires"]
                        if self.debug:
                            print(dependencies)
                        self.set_lifecycle("pre-build")
                        self.set_parent(filename)
                        for dependency in dependencies.splitlines():
                            self._process_requirement_dependency(dependency, filename)

    def process_setup_py(self, filename):
        # Process setup.py file
        if len(filename) > 0:
            # Check file exists
            filePath = pathlib.Path(filename)
            # Check path exists and is a valid file
            if filePath.exists() and filePath.is_file():
                dependencies = []
                install_requires_found = False
                with open(filename, "r") as setup_file:
                    content = setup_file.read()
                    try:
                        setup_ast = ast.parse(content, filename=filename)
                        for node in ast.walk(setup_ast):
                            if (
                                isinstance(node, ast.keyword)
                                and node.arg == "install_requires"
                                and isinstance(
                                    node.value, (ast.List, ast.Tuple)
                                )
                            ):
                                install_requires_found = True
                                dependencies = []
                                for element in node.value.elts:
                                    try:
                                        value = ast.literal_eval(element)
                                    except (SyntaxError, ValueError):
                                        continue
                                    if isinstance(value, str):
                                        dependencies.append(value)
                                break
                    except SyntaxError:
                        pass
                    # Read the file into a stream and search for list if dependencies specified by install_requires
                    stream = content.replace("\n", "")
                    match = re.search(r"install_requires\s*=\s*\[([^\]]+)\]", stream)
                    if match and not install_requires_found:
                        dependency_list = match.group(1).strip()
                        dependencies = [
                            dep.strip().replace('"', "").replace("'", "")
                            for dep in dependency_list.split(",")
                            if len(dep) > 0
                        ]
                    # Method 2: Handle multiline string with .split()
                    # Handles: install_requires = """package==1.0\npackage2>=2.0""".split()
                    # Also handles single quotes: install_requires = '''...'''.split()
                    if not dependencies:
                        split_match = re.search(
                            r'install_requires\s*=\s*["\'"]{3}([^"\']+)["\'"]{3}\.split\(\)',
                            content,
                            re.DOTALL,
                        )
                        if split_match:
                            # Extract dependencies from the multiline string
                            deps_block = split_match.group(1).strip()
                            # Split by newlines and filter out empty lines
                            dependencies = [
                                line.strip()
                                for line in deps_block.split("\n")
                                if line.strip() and not line.strip().startswith("#")
                            ]
                if self.debug:
                    print(dependencies)
                self.set_lifecycle("pre-build")
                self.set_parent(filename)
                for dependency in dependencies:
                    self._process_requirement_dependency(dependency, filename)

    def process_pylock(self, filename):
        # Process pylock.toml file
        if len(filename) > 0:
            # Check file exists
            filePath = pathlib.Path(filename)
            # Check path exists and is a valid file
            if filePath.exists() and filePath.is_file():
                with open(filename, "rb") as file:
                    if sys.version_info >= (3, 11):
                        pylock_data = toml.load(file)
                    else:
                        pylock_data = toml.loads(file.read().decode("utf-8"))
                    if "lock-version" in pylock_data:
                        if self.debug:
                            print(pylock_data)
                        if "packages" in pylock_data:
                            self.set_lifecycle("pre-build")
                            self.set_parent(filename)
                            for package in pylock_data["packages"]:
                                requirement = package["name"]
                                if "version" in package:
                                    requirement = f"{requirement}=={package['version']}"
                                self._process_requirement_dependency(
                                    requirement,
                                    filename,
                                )
                                if "dependencies" in package:
                                    for dependency in package["dependencies"]:
                                        self._create_relationship(
                                            dependency["name"], package["name"]
                                        )

    def process_uvlock_file(self, filename):
        # Process uv.lock file
        if len(filename) > 0:
            # Check file exists
            filePath = pathlib.Path(filename)
            # Check path exists and is a valid file
            if filePath.exists() and filePath.is_file():
                with open(filename, "rb") as file:
                    uvlock_data = toml.load(file)
                    if self.debug:
                        print(uvlock_data)
                    if "package" in uvlock_data:
                        self.set_lifecycle("build")
                        self.set_parent(filename)
                        for package in uvlock_data["package"]:
                            if "version" in package:
                                self._process_requirement_dependency(
                                    f"{package['name']}=={package['version']}", filename
                                )
                                if "dependencies" in package:
                                    for dependency in package["dependencies"]:
                                        self._create_relationship(
                                            dependency["name"], package["name"]
                                        )
