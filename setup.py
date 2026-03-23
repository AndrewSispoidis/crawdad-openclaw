from setuptools import setup

setup(
    name="crawdad-openclaw",
    version="0.1.0",
    description="Crawdad security skill for OpenClaw — runtime protection for AI agents.",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Andrew Sispoidis",
    url="https://getcrawdad.dev",
    license="Apache-2.0",
    py_modules=["crawdad_skill"],
    python_requires=">=3.8",
    install_requires=[
        "httpx>=0.24",
    ],
    extras_require={
        "dev": ["pytest>=7.0"],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "License :: OSI Approved :: Apache Software License",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
    ],
)
