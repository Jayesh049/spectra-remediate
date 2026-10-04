"""SPECTRA code analysis: a multi-language parser and AST/CFG extraction pipeline.

Phase 1, functionality 1. Data-flow graphs, the SAST baseline, the labeled dataset
pipeline and the evaluation harness build on these tables and are not part of it.
"""

__version__ = "0.1.0"

from .schema import SCHEMA_VERSION  # noqa: E402

__all__ = ["SCHEMA_VERSION", "__version__"]
