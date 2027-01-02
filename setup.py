import re

from setuptools import find_packages, setup

with open("requirements.txt", encoding="utf-8") as f:
    requirements = f.read().splitlines()

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

# PyPI shows the README on its own, where links to other files of the project do not work.
REPOSITORY = "https://github.com/openbreach/CanoP"
long_description = re.sub(
    r'((?:src|srcset)=")(?=docs/)', rf"\1{REPOSITORY}/raw/main/", long_description
)
long_description = re.sub(
    r"(\]\()(?![a-z]+:|#)(?=[^)\s]+\))", rf"\1{REPOSITORY}/blob/main/", long_description
)

with open("canop/__init__.py", encoding="utf-8") as f:
    version = re.search(r'^__version__ = "(.+)"$', f.read(), re.MULTILINE).group(1)

setup(
    name="canop",
    version=version,
    description="A local security scanner for AI-generated Python code.",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="CanoP Security",
    author_email="canop.security@gmail.com",
    url=REPOSITORY,
    license="MIT",
    license_files=("LICENSE",),
    packages=find_packages(exclude=["tests", "tests.*"]),
    include_package_data=True,
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "canop=canop.cli:cli",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3 :: Only",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Programming Language :: Python :: 3.15",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.11",
)
