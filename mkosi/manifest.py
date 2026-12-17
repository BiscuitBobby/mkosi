# SPDX-License-Identifier: LGPL-2.1-or-later

import dataclasses
import datetime
import json
import logging
import re
import subprocess
import textwrap
import uuid
from collections import defaultdict
from typing import IO, Any, Optional
from urllib.parse import quote

from mkosi.config import ManifestFormat, OutputFormat
from mkosi.context import Context
from mkosi.distribution import PackageType
from mkosi.installer.apt import Apt
from mkosi.installer.pacman import Pacman
from mkosi.log import complete_step
from mkosi.run import run
from mkosi.util import read_env_file


def purl_it(type: str, namespace: str, name: str, version: str, arch: dict[str, str]) -> str:
    purl = f"pkg:{type.lower()}/{quote(namespace.lower(), safe=':')}/{quote(name, safe=':')}"
    if version:
        purl += f"@{quote(version, safe=':')}"
    q = {k.lower(): v for k, v in arch.items() if v}  # empty value == absent, per spec
    if q:
        purl += "?" + "&".join(f"{k}={quote(q[k], safe=':')}" for k in sorted(q))
    return purl


@dataclasses.dataclass
class PackageManifest:
    """A description of a package

    The fields used here must match
    https://systemd.io/COREDUMP_PACKAGE_METADATA/#well-known-keys.
    """

    type: str
    name: str
    version: str
    architecture: str
    size: int
    hash: Optional[str] = None
    dependencies: Optional[list[str]] = None
    homepage: Optional[str] = None
    maintainer: Optional[str] = None
    licenses: Optional[list[str]] = None

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class SourcePackageManifest:
    name: str
    changelog: Optional[str]
    packages: list[PackageManifest] = dataclasses.field(default_factory=list)

    def add(self, package: PackageManifest) -> None:
        self.packages.append(package)

    def report(self) -> str:
        size = sum(p.size for p in self.packages)

        t = textwrap.dedent(
            f"""\
            SourcePackage: {self.name}
            Packages:      {" ".join(p.name for p in self.packages)}
            Size:          {size}
            """
        )
        if self.changelog:
            t += f"""\nChangelog:\n{self.changelog}\n"""
        return t


@dataclasses.dataclass
class Manifest:
    context: Context
    packages: list[PackageManifest] = dataclasses.field(default_factory=list)
    source_packages: dict[str, SourcePackageManifest] = dataclasses.field(default_factory=dict)
    extension: dict[str, str] = dataclasses.field(default_factory=dict)

    _init_timestamp: datetime.datetime = dataclasses.field(
        init=False, default_factory=lambda: datetime.datetime.now().replace(microsecond=0)
    )

    def _get_deb_package_licenses(self, name: str) -> list[str]:
        root = self.context.root.resolve()
        copyright_file = root / "usr/share/doc" / name.partition(":")[0] / "copyright"
        try:
            x = copyright_file.resolve(strict=True)
            x.relative_to(root)
            package_copyright = x.read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, ValueError):
            return []

        try:
            from debian.copyright import Copyright, NotMachineReadableError

            try:
                copyright = Copyright(package_copyright.splitlines())
                licenses: set[str] = set()
                for paragraph in copyright.all_paragraphs():
                    synopsis = getattr(paragraph.license, "synopsis", None)
                    if isinstance(synopsis, str) and synopsis.strip():
                        licenses.add(synopsis.strip())
                return sorted(licenses)
            except (ValueError, NotMachineReadableError) as e:
                logging.warning("Unable to parse copyright file for %s: %s", name, e)

        except ImportError:
            pass

        # We need to grep for the license information if the copyright file is not machine readable format
        return sorted(
            {
                license.strip()
                for license in re.findall(r"^License:[ \t]*(.+)$", package_copyright, re.MULTILINE)
            }
        )

    def _get_deb_hash(self, name: str, version: str, arch: str) -> Optional[str]:
        try:
            result = run(
                Apt.cmd(self.context, "apt") + ["show", "--full", f"{name}={version}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                sandbox=Apt.sandbox(self.context, apivfs=False),
                env=Apt.finalize_environment(self.context),  # this is for APT_CONFIG
            )
            match = re.search(r"^SHA256:\s*([a-fA-F0-9]+)", str(result.stdout.strip()), re.MULTILINE)
            return match.group(1) if match else None

        except Exception as e:
            logging.warning("Manually parsing Packages for %s: %s", name, e)

            x = self.context.metadata_dir / "lib/apt/lists"
            result = run(
                [
                    "awk",
                    "-v",
                    f"name={name}",
                    r'BEGIN{RS=""} index($0, "Package: " name "\n") == 1 {print; print ""}',
                    *x.glob("*_Packages"),
                ],
                stdout=subprocess.PIPE,
                sandbox=self.context.sandbox(options=["--ro-bind", x, x]),
            )
            match = re.search(
                rf"Architecture:\s*{re.escape(arch)}.*?SHA256:\s*([a-fA-F0-9]+)",
                result.stdout.strip(),
                re.DOTALL,
            )
            return match.group(1) if match else None

    def need_source_info(self) -> bool:
        return ManifestFormat.changelog in self.context.config.manifest_format

    def record_packages(self) -> None:
        with complete_step("Recording packages in manifest…"):
            if self.context.config.distribution.installer.package_type() == PackageType.rpm:
                self.record_rpm_packages()
            if self.context.config.distribution.installer.package_type() == PackageType.deb:
                self.record_deb_packages()
            if self.context.config.distribution.installer.package_type() == PackageType.pkg:
                self.record_pkg_packages()

    def record_rpm_packages(self) -> None:
        c = run(
            [
                "rpm",
                "--root=/buildroot",
                "--query",
                "--all",
                "--queryformat", r"%{NEVRA}\t%{SOURCERPM}\t%{NAME}\t%{ARCH}\t%{LONGSIZE}\t%{INSTALLTIME}\t%{LICENSE}\t%{SHA256HEADER}\t%{URL}\t%{PACKAGER}\t%{VENDOR}\n",  # noqa: E501
            ],
            stdout=subprocess.PIPE,
            sandbox=(
                self.context.sandbox(options=["--ro-bind", self.context.root, "/buildroot"])
            ),
        )  # fmt: skip

        packages = sorted(c.stdout.splitlines())

        for package in packages:
            nevra, srpm, name, arch, size, installtime, license, sha256header, url, packager, vendor = (
                package.split("\t")
            )

            assert nevra.startswith(f"{name}-")
            evra = nevra.removeprefix(f"{name}-")
            # Some packages have architecture '(none)', and it's not part of NEVRA, e.g.:
            # gpg-pubkey-45719a39-5f2c0192 gpg-pubkey (none) 0 1635985199
            if arch != "(none)":
                assert nevra.endswith(f".{arch}")
                evr = evra.removesuffix(f".{arch}")
            else:
                evr = evra
                arch = ""

            # If we are creating a layer based on a BaseImage=, e.g. a sysext, filter by
            # packages that were installed in this execution of mkosi. We assume that the
            # upper layer is put together in one go, which currently is always true.
            if (
                self.context.config.base_trees
                and datetime.datetime.fromtimestamp(int(installtime)) < self._init_timestamp
            ):
                continue

            d = run(
                [
                    "rpm",
                    "--root=/buildroot",
                    "-qR",
                    name,
                ],
                stdout=subprocess.PIPE,
                sandbox=(self.context.sandbox(options=["--ro-bind", self.context.root, "/buildroot"])),
            )

            manifest = PackageManifest(
                "rpm",
                name,
                evr,
                arch,
                int(size),
                licenses=license.split(" AND "),
                hash=sha256header,
                homepage=url if url else None,
                maintainer=packager or vendor or None,
                dependencies=list(
                    set([dependency.strip() for dependency in d.stdout.splitlines() if dependency.strip()])
                ),
            )
            self.packages.append(manifest)

            if not self.need_source_info():
                continue

            source = self.source_packages.get(srpm)
            if source is None:
                c = run(
                    [
                        "rpm",
                        "--root=/buildroot",
                        "--query",
                        "--changelog",
                        nevra,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    sandbox=self.context.sandbox(options=["--ro-bind", self.context.root, "/buildroot"]),
                )
                changelog = c.stdout.strip()
                source = SourcePackageManifest(srpm, changelog)
                self.source_packages[srpm] = source

            source.add(manifest)

    def record_deb_packages(self) -> None:
        c = run(
            [
                "dpkg-query",
                "--admindir=/buildroot/var/lib/dpkg",
                "--show",
                "--showformat", r"${Package}\t${source:Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${db-fsys:Last-Modified}\t${Depends}\t${Pre-Depends}\t${Homepage}\t${Maintainer}\n",  # noqa: E501
            ],
            stdout=subprocess.PIPE,
            sandbox=self.context.sandbox(options=["--ro-bind", self.context.root, "/buildroot"]),
        )  # fmt: skip

        packages = sorted(c.stdout.splitlines())

        for package in packages:
            name, source, version, arch, size, installtime, depends, pre_depends, homepage, maintainer = (
                package.split("\t")
            )

            # dpkg records the size in KBs, the field is optional db-fsys:Last-Modified is not available in
            # very old dpkg, so just skip creating the manifest for sysext when building on very old
            # distributions by setting the timestamp to epoch. This only affects Ubuntu Bionic which is
            # nearing EOL.  If we are creating a layer based on a BaseImage=, e.g. a sysext, filter by
            # packages that were installed in this execution of mkosi. We assume that the upper layer is put
            # together in one go, which currently is always true.
            install_timestamp = datetime.datetime.fromtimestamp(int(installtime) if installtime else 0)
            if self.context.config.base_trees and install_timestamp < self._init_timestamp:
                continue

            manifest = PackageManifest(
                "deb",
                name,
                version,
                arch,
                int(size or 0) * 1024,
                hash=self._get_deb_hash(name, version, arch),
                dependencies=list(
                    set(
                        [dependency.strip() for dependency in depends.split(",") if dependency.strip()]
                        + [dependency.strip() for dependency in pre_depends.split(",") if dependency.strip()]
                    )
                ),
                homepage=homepage or None,
                maintainer=maintainer or None,
                licenses=self._get_deb_package_licenses(name),
            )
            self.packages.append(manifest)

            if not self.need_source_info():
                continue

            source_package = self.source_packages.get(source)
            if source_package is None:
                # Yes, --quiet is specified twice, to avoid output about download stats. Note that the
                # argument of the 'changelog' verb is the binary package name, not the source package
                # name. We also have to set "Dir" explicitly because apt has no separate option to configure
                # the changelog directory. Apt.invoke() sets all options that are interpreted relative to Dir
                # to absolute paths by default so this is safe.
                result = Apt.invoke(
                    self.context,
                    "changelog",
                    ["--quiet", "--quiet", "-o", "Dir=/buildroot", name],
                    stdout=subprocess.PIPE,
                )
                source_package = SourcePackageManifest(source, result.stdout.strip())
                self.source_packages[source] = source_package

            source_package.add(manifest)

    def record_pkg_packages(self) -> None:
        packages = sorted((self.context.root / "var/lib/pacman/local").glob("*/desc"))

        for desc in packages:
            name, version, source, arch, size, url, packager, licenses, depends = Pacman.parse_pkg_desc(desc)
            result = Pacman.invoke(
                self.context,
                "--sync",
                ["--print-format=%h", "-dd", f"{name}={version}"],
                stdout=subprocess.PIPE,
            )
            hash = result.stdout.strip()

            package = PackageManifest(
                "pkg",
                name,
                version,
                arch,
                int(size) if size else 0,
                hash=hash,
                homepage=url,
                maintainer=packager,
                licenses=[i for license in licenses for i in license.split(" AND ")] or None,
                dependencies=depends or None,
            )
            self.packages.append(package)

            source_package = self.source_packages.get(source)
            if source_package is None:
                source_package = SourcePackageManifest(source, None)
                self.source_packages[source] = source_package
            source_package.add(package)

    def record_extension_release(self) -> None:
        if self.context.config.output_format not in (OutputFormat.sysext, OutputFormat.confext):
            return

        with complete_step(f"Recording {type} information in manifest…"):
            d = "usr/lib" if self.context.config.output_format == OutputFormat.sysext else "etc"
            p = self.context.root / d / f"extension-release.d/extension-release.{self.context.config.output}"

            self.extension = read_env_file(p)

    def has_data(self) -> bool:
        # We might add more data in the future
        return len(self.packages) > 0 or len(self.extension) > 0

    def as_dict(self) -> dict[str, Any]:
        config = {
            "name": self.context.config.image_id or "image",
            "distribution": str(self.context.config.distribution),
            "architecture": str(self.context.config.architecture),
            "output_format": str(self.context.config.output_format),
        }
        if self.context.config.image_version is not None:
            config["version"] = self.context.config.image_version
        if self.context.config.release is not None:
            config["release"] = self.context.config.release

        return {
            # Bump this when incompatible changes are made to the manifest format.
            "manifest_version": 1,
            # Describe the image itself.
            "config": config,
            # Describe the image content in terms of packages.
            "packages": [package.as_dict() for package in self.packages],
            # Describe the SYSEXT / CONFEXT metadata.
            "extension": self.extension,
        }

    def write_json(self, out: IO[str]) -> None:
        json.dump(self.as_dict(), out, indent=2)

    def write_sbom(self, out: IO[str]) -> None:

        content = self.as_dict()

        sbom: dict[str, Any] = {}
        sbom["components"] = []
        sbom["metadata"] = {}
        sbom["metadata"]["tools"] = {}
        sbom["metadata"]["tools"]["components"] = []
        root = {
            "bom-ref": content["config"]["name"],
            "name": content["config"]["name"],
            "properties": [
                {"name": "architecture", "value": content["config"]["architecture"]},
                {"name": "distribution", "value": content["config"]["distribution"]},
                {"name": "output_format", "value": content["config"]["output_format"]},
            ],
            "type": "operating-system",
            "version": content["config"]["release"],
        }
        sbom["metadata"]["component"] = root

        components_by_name = defaultdict(list)
        packages_and_components = []
        for package in content["packages"]:
            name = package["name"]
            version = package["version"]
            arch = package["architecture"]
            url = package["homepage"]

            # purl type for arch is alpm, not pkg
            type = "alpm" if package["type"] == "pkg" else package["type"]

            component = {
                "bom-ref": f"{name}@{version}:{arch}",
                "type": "library",
                "name": name,
                "version": version,
                "group": "packages",
                "hashes": [{"alg": "SHA-256", "content": package["hash"]}] if package["hash"] else None,
                "licenses": [{"license": {"name": i}} for i in (package["licenses"] or [None]) if i],
                "supplier": {"name": package["maintainer"]} if package["maintainer"] else None,
                "purl": purl_it(type, content["config"]["distribution"], name, version, {"arch": arch}),
            }

            if url:
                component["externalReferences"] = [{"type": "website", "url": url}]

            sbom["components"].append(component)
            components_by_name[name].append((package, component))
            packages_and_components.append((package, component))

        sbom["dependencies"] = []
        ind = ["all", "noarch", "any"]
        for package, component in packages_and_components:
            resolved = {}
            for i in package.get("dependencies") or []:
                matches = {}
                for alternative in i.split(" | "):
                    # avoid version info like "package (>= 1)", "package >= 1"
                    name = re.split(r" \(|\s*[<>=]", alternative, maxsplit=1)[0].strip()

                    if any(j in name for j in " :[]<>"):
                        continue

                    for installed, k in components_by_name.get(name, []):
                        if (
                            package["architecture"] != installed["architecture"]
                            and package["architecture"] not in ind
                            and installed["architecture"] not in ind
                        ):
                            continue
                        matches[k["bom-ref"]] = k

                if len(matches) == 1:
                    resolved.update(matches)

            sbom["dependencies"].append(
                {
                    "ref": component["bom-ref"],
                    "dependsOn": list(resolved.keys()),
                }
            )
        sbom["dependencies"].extend(
            [{"ref": root["bom-ref"], "dependsOn": [i["bom-ref"] for i in sbom["components"]]}]
        )
        sbom["serialNumber"] = f"urn:uuid:{uuid.uuid4()}"
        sbom["version"] = 1
        sbom["$schema"] = "http://cyclonedx.org/schema/bom-1.5.schema.json"
        sbom["bomFormat"] = "CycloneDX"
        sbom["specVersion"] = "1.5"

        json.dump(sbom, out, indent=2)

    def write_package_report(self, out: IO[str]) -> None:
        """Create a human-readable report about packages

        This is modelled after "Fedora compose reports" that are sent
        to fedora-devel. The format describes added and removed
        packages, and includes the changelogs. A diff between two such
        reports shows what changed *in* the packages quite nicely.
        """
        out.write(f"Packages: {len(self.packages)}\n")
        out.write(f"Size:     {sum(p.size for p in self.packages)}")

        for package in self.source_packages.values():
            out.write(f"\n{80 * '-'}\n")
            out.write(package.report())
