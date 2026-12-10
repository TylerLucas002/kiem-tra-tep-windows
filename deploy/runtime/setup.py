from pathlib import Path
import platform
from runpy import run_path

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.command.build_py import build_py


class BuildRuntime(build_py):
    def run(self):
        super().run()
        if platform.system() == "Linux" and platform.machine() == "x86_64":
            installer = Path(__file__).resolve().parent / "pe_review_runtime" / "install.py"
            assets = run_path(str(installer))
            target = Path(self.build_lib).resolve() / "pe_review_runtime" / assets["GHIDRA_DIRECTORY"]
            assets["install_headless_ghidra"](target)


class RuntimeWheel(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        _, _, platform_tag = super().get_tag()
        return "py3", "none", platform_tag


setup(cmdclass={"build_py": BuildRuntime, "bdist_wheel": RuntimeWheel})
