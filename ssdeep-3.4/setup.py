#!/usr/bin/env python

import glob
import os
import subprocess
import sys

import setuptools
from packaging.version import Version
from setuptools import find_packages, setup
from setuptools.command.build import build
from setuptools.command.install import install

base_dir = os.path.dirname(os.path.abspath(__file__))
src_dir = os.path.join(base_dir, "src")

sys.path.insert(0, src_dir)

# Use the system-installed ssdeep library by default.
# Set BUILD_LIB=1 to compile the bundled ssdeep library.
use_system_lib = os.environ.get("BUILD_LIB") != "1"


class CFFIBuild(build):
    def finalize_options(self):
        self.distribution.ext_modules = get_ext_modules()
        super().finalize_options()


class CFFIInstall(install):
    def finalize_options(self):
        self.distribution.ext_modules = get_ext_modules()
        super().finalize_options()


def build_ssdeep():
    """Build the bundled ssdeep C library."""

    ssdeep_dir = os.path.join(src_dir, "ssdeep-lib")

    returncode = subprocess.call(
        "sh configure && make",
        shell=True,
        cwd=ssdeep_dir
    )

    if returncode == 0:
        return

    print("Failed while building ssdeep library with configure and make.")
    print("Retrying with autoreconf...")

    returncode = subprocess.call(
        "libtoolize && autoreconf --force",
        shell=True,
        cwd=ssdeep_dir
    )

    if returncode != 0:
        returncode = subprocess.call(
            "automake --add-missing && autoreconf --force",
            shell=True,
            cwd=ssdeep_dir
        )

        if returncode != 0:
            sys.exit("Failed to reconfigure the ssdeep project.")

    returncode = subprocess.call(
        "sh configure && make",
        shell=True,
        cwd=ssdeep_dir
    )

    if returncode != 0:
        sys.exit("Failed while building ssdeep library.")


def get_ext_modules():
    """Configure the CFFI extension module."""

    from ssdeep.binding import Binding

    if use_system_lib:
        binding = Binding()
    else:
        build_ssdeep()

        binding = Binding(
            extra_objects=get_objects(),
            include_dirs=[
                os.path.join(src_dir, "ssdeep-lib")
            ],
            libraries=[]
        )

    binding.verify()

    return [
        binding.ffi.verifier.get_extension()
    ]


def get_objects():
    """Find compiled ssdeep object files."""

    object_dir = os.path.join(
        src_dir,
        "ssdeep-lib",
        ".libs"
    )

    objects = glob.glob(
        os.path.join(object_dir, "*.o")
    )

    if objects:
        return objects

    return glob.glob(
        os.path.join(object_dir, "*.obj")
    )


# Load package metadata.
about = {}

about_file = os.path.join(
    src_dir,
    "ssdeep",
    "__about__.py"
)

with open(about_file, encoding="utf-8") as f:
    exec(f.read(), about)


# Read README.
readme_file = os.path.join(
    base_dir,
    "README.rst"
)

with open(readme_file, encoding="utf-8") as f:
    long_description = f.read()


# Determine setup requirements.
if Version(setuptools.__version__) < Version("12"):
    legacy_setup_requires = ["pytest-runner<2.4"]
else:
    legacy_setup_requires = ["pytest-runner"]


setup(
    name=about["__title__"],
    version=about["__version__"],

    description=about["__summary__"],
    long_description=long_description,
    license=about["__license__"],
    url=about["__uri__"],

    zip_safe=False,

    author=about["__author__"],

    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: GNU Lesser General Public License v3 or later (LGPLv3+)",
        "Operating System :: OS Independent",
        "Programming Language :: Python",
        "Programming Language :: Python :: 2",
        "Programming Language :: Python :: 2.7",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.2",
        "Programming Language :: Python :: 3.3",
        "Programming Language :: Python :: 3.4",
        "Programming Language :: Python :: 3.5",
        "Programming Language :: Python :: 3.6",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: Implementation :: CPython",
        "Programming Language :: Python :: Implementation :: PyPy",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],

    keywords="ssdeep",

    install_requires=[
        "cffi>=0.8.6",
        "six>=1.4.1",
    ],

    setup_requires=[
        "cffi>=0.8.6",
        "six>=1.4.1",
        "packaging",
    ] + legacy_setup_requires,

    tests_require=[
        "pytest",
    ],

    extras_require={
        "docstest": [
            "doc8",
            "readme_renderer>=16.0",
            "sphinx",
            "sphinx_rtd_theme",
        ],
    },

    package_dir={
        "": "src"
    },

    packages=find_packages(
        where="src",
        exclude=[
            "_cffi_src",
            "_cffi_src.*",
        ]
    ),

    include_package_data=True,

    cmdclass={
        "build": CFFIBuild,
        "install": CFFIInstall,
    },

    ext_package="ssdeep",
)
