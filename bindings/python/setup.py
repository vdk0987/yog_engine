"""Build the YOG Python wheel, bundling the ``yog_shared`` C library.

The wheel is self-contained: ``pip install yog-policy`` (or
``python -m build``) compiles ``yog_shared`` with CMake and copies the
resulting ``yog.dll`` / ``libyog.so`` / ``libyog.dylib`` into the ``yog``
package, so ``from yog import Yog`` works with no separate build step.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from setuptools.command.build_py import build_py
from setuptools import Distribution, setup

try:
    from setuptools.command.bdist_wheel import bdist_wheel
except ImportError:  # pragma: no cover - older setuptools
    from wheel.bdist_wheel import bdist_wheel


class BinaryDistribution(Distribution):
    """Mark the distribution non-pure so the wheel is platform-tagged."""

    def has_ext_modules(self) -> bool:
        return True


class PlatformWheel(bdist_wheel):
    """Tag the wheel as py3-none-<platform> since it bundles libyog/yog.dll."""

    def get_tag(self) -> tuple[str, str, str]:
        _, _, plat = super().get_tag()
        return "py3", "none", plat


class BuildPyWithYog(build_py):
    """Build the C shared library first, then copy Python files into the wheel."""

    def run(self) -> None:
        # bindings/python/setup.py -> repository root / yog
        root = Path(__file__).resolve().parents[2]
        yog_dir = root / "yog"

        # CMake output goes into a throwaway build tree.
        build_temp = Path("build") / "temp-yog-cmake"
        build_temp.mkdir(parents=True, exist_ok=True)
        cmake_build = build_temp / "cmake-build"
        lib_out = build_temp / "lib"
        lib_out.mkdir(parents=True, exist_ok=True)

        cfg = "Release"
        cmake_cmd = [
            sys.executable,
            "-m",
            "cmake",
            "-S",
            str(yog_dir),
            "-B",
            str(cmake_build),
            "-DCMAKE_BUILD_TYPE=" + cfg,
            "-DCMAKE_LIBRARY_OUTPUT_DIRECTORY=" + str(lib_out),
            "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY=" + str(lib_out),
            "-DCMAKE_LIBRARY_OUTPUT_DIRECTORY_RELEASE=" + str(lib_out),
            "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE=" + str(lib_out),
            "-DYOG_WASM=OFF",
        ]
        if sys.platform == "win32":
            cmake_cmd += ["-A", "x64"]

        self.announce("configuring yog_shared with CMake", level=3)
        subprocess.check_call(cmake_cmd)

        self.announce("building yog_shared", level=3)
        subprocess.check_call(
            cmake_cmd[:3] + ["--build", str(cmake_build), "--target", "yog_shared", "--config", cfg]
        )

        # Locate the built shared library (never match .sln/.vcxproj/etc.).
        if sys.platform == "win32":
            patterns = ["yog.dll"]
        elif sys.platform == "darwin":
            patterns = ["libyog.dylib", "yog.dylib"]
        else:
            patterns = ["libyog.so", "yog.so"]

        search_dirs = [lib_out, lib_out / cfg]
        candidates: list[Path] = []
        for directory in search_dirs:
            if directory.is_dir():
                for pat in patterns:
                    candidates.extend(directory.glob(pat))
        if not candidates:
            for pat in patterns:
                candidates.extend(cmake_build.rglob(pat))
        if not candidates:
            raise RuntimeError("could not find the built yog shared library")

        lib_file = candidates[0]
        self.announce(f"bundling {lib_file.name} into the wheel", level=3)

        # Copy the Python modules first, then copy the shared library into build_lib/yog
        # so the wheel is self-contained without polluting the source tree.
        super().run()
        target_pkg_dir = Path(self.build_lib) / "yog"
        target_pkg_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(lib_file, target_pkg_dir / lib_file.name)


setup(
    packages=["yog"],
    package_data={"yog": ["*.so", "*.dll", "*.dylib", "*.pyd"]},
    distclass=BinaryDistribution,
    cmdclass={"build_py": BuildPyWithYog, "bdist_wheel": PlatformWheel},
)
