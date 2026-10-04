"""The versioned graph schema, ``spectra.graph/v1``.

Every table the pipeline writes is declared here once, so the exporters, the
tests and the loaders of later work (the dataset pipeline, the Phase 2 models)
agree on column names, column types and the frozen integer ids of the enums.
"""

from __future__ import annotations

from enum import Enum, IntEnum

SCHEMA_VERSION = "spectra.graph/v1"

ENTRY_ID = 0
EXIT_ID = 1


class ParseStatus(str, Enum):
    OK = "ok"              # parsed with no syntax errors
    PARTIAL = "partial"    # parsed, but the tree holds ERROR or MISSING nodes
    FAILED = "failed"      # the analyzer failed on this file (timeout, crash, internal error)
    SKIPPED = "skipped"    # deliberately not parsed (too large, binary, minified)


class NodeKind(IntEnum):
    """Language-neutral AST kinds.

    The integer values are frozen. Phase 2 uses them as node-feature ids, so a new
    kind is appended, never inserted, and an existing value is never reused.
    """

    OTHER = 0
    MODULE = 1
    CLASS = 2
    FUNCTION = 3
    LAMBDA = 4
    BLOCK = 5
    IF = 6
    LOOP = 7
    SWITCH = 8
    CASE = 9
    TRY = 10
    CATCH = 11
    FINALLY = 12
    RETURN = 13
    THROW = 14
    BREAK = 15
    CONTINUE = 16
    GOTO = 17
    LABEL = 18
    CALL = 19
    ASSIGN = 20
    DECLARATION = 21
    PARAMETER = 22
    IDENTIFIER = 23
    LITERAL = 24
    MEMBER_ACCESS = 25
    BINARY_OP = 26
    UNARY_OP = 27
    EXPRESSION = 28
    STATEMENT = 29
    TYPE = 30
    IMPORT = 31
    COMMENT = 32
    ERROR = 33
    WITH = 34


class UnitKind(str, Enum):
    MODULE = "module"
    FUNCTION = "function"
    METHOD = "method"
    CONSTRUCTOR = "constructor"
    LAMBDA = "lambda"
    INITIALIZER = "initializer"


class CfgNodeKind(str, Enum):
    ENTRY = "ENTRY"
    EXIT = "EXIT"
    STATEMENT = "STATEMENT"
    CONDITION = "CONDITION"
    CASE = "CASE"
    HANDLER = "HANDLER"
    FINALLY = "FINALLY"
    LABEL = "LABEL"


class EdgeKind(str, Enum):
    FALLTHROUGH = "FALLTHROUGH"
    TRUE = "TRUE"
    FALSE = "FALSE"
    CASE = "CASE"
    DEFAULT = "DEFAULT"
    BACK = "BACK"
    BREAK = "BREAK"
    CONTINUE = "CONTINUE"
    RETURN = "RETURN"
    THROW = "THROW"
    EXCEPTION = "EXCEPTION"
    FINALLY = "FINALLY"
    GOTO = "GOTO"


class CfgStatus(str, Enum):
    OK = "ok"
    PARTIAL = "partial"      # syntax errors in the unit, or a jump whose target could not be resolved
    TRUNCATED = "truncated"  # nesting deeper than the builder's guard; only ENTRY -> EXIT is emitted


# --- table declarations: (column, arrow type) -------------------------------------------

FILES_SCHEMA = (
    ("file_id", "string"),
    ("path", "string"),
    ("language", "string"),
    ("grammar", "string"),
    ("grammar_version", "string"),
    ("encoding", "string"),
    ("content_sha256", "string"),
    ("size_bytes", "int64"),
    ("loc", "int64"),
    ("parse_status", "string"),
    ("skip_reason", "string"),
    ("error_nodes", "int32"),
    ("missing_nodes", "int32"),
    ("ast_nodes", "int32"),
    ("functions", "int32"),
)

AST_SCHEMA = (
    ("file_id", "string"),
    ("node_id", "int32"),
    ("parent_id", "int32"),
    ("child_index", "int32"),
    ("field_name", "string"),
    ("type", "string"),
    ("kind", "int16"),
    ("is_named", "bool"),
    ("is_error", "bool"),
    ("is_missing", "bool"),
    ("start_byte", "int64"),
    ("end_byte", "int64"),
    ("start_line", "int32"),
    ("start_col", "int32"),
    ("end_line", "int32"),
    ("end_col", "int32"),
    ("text", "string"),
)

FUNCTION_SCHEMA = (
    ("function_id", "string"),
    ("file_id", "string"),
    ("ast_node_id", "int32"),
    ("name", "string"),
    ("qualified_name", "string"),
    ("unit_kind", "string"),
    ("start_line", "int32"),
    ("end_line", "int32"),
    ("cfg_nodes", "int32"),
    ("cfg_edges", "int32"),
    ("cyclomatic", "int32"),
    ("unreachable_nodes", "int32"),
    ("exit_reachable", "bool"),
    ("cfg_status", "string"),
)

CFG_NODE_SCHEMA = (
    ("function_id", "string"),
    ("cfg_node_id", "int32"),
    ("kind", "string"),
    ("ast_node_id", "int32"),
    ("start_line", "int32"),
    ("end_line", "int32"),
    ("reachable", "bool"),
)

CFG_EDGE_SCHEMA = (
    ("function_id", "string"),
    ("src", "int32"),
    ("dst", "int32"),
    ("kind", "string"),
)

# Timings live in their own table so the five graph tables stay byte-for-byte reproducible.
TIMINGS_SCHEMA = (
    ("file_id", "string"),
    ("parse_ms", "float64"),
    ("cfg_ms", "float64"),
)

VIOLATION_SCHEMA = (
    ("function_id", "string"),
    ("code", "string"),
    ("detail", "string"),
)

TABLES = {
    "files": FILES_SCHEMA,
    "ast_nodes": AST_SCHEMA,
    "functions": FUNCTION_SCHEMA,
    "cfg_nodes": CFG_NODE_SCHEMA,
    "cfg_edges": CFG_EDGE_SCHEMA,
    "timings": TIMINGS_SCHEMA,
    "cfg_violations": VIOLATION_SCHEMA,
}

GRAPH_TABLES = ("files", "ast_nodes", "functions", "cfg_nodes", "cfg_edges")


def new_columns(schema: tuple[tuple[str, str], ...]) -> dict[str, list]:
    return {name: [] for name, _ in schema}
