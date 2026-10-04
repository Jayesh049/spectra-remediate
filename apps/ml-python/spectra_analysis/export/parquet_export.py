"""Stream analyses into one Parquet file per table.

Rows are buffered and flushed in fixed-size batches in input order, so the same
input produces byte-identical graph tables on every run.
"""

from __future__ import annotations

from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from ..schema import TABLES, new_columns

_ARROW = {
    "string": pa.string(),
    "int16": pa.int16(),
    "int32": pa.int32(),
    "int64": pa.int64(),
    "float64": pa.float64(),
    "bool": pa.bool_(),
}


def arrow_schema(columns: tuple) -> pa.Schema:
    return pa.schema([pa.field(name, _ARROW[kind]) for name, kind in columns])


def _extend_columns(buffer: dict, columns: dict) -> None:
    for name, values in columns.items():
        buffer[name].extend(values)


def _extend_rows(buffer: dict, rows: list) -> None:
    for row in rows:
        for name in buffer:
            buffer[name].append(row.get(name))


class ParquetRunWriter:
    def __init__(self, out_dir: str, flush_rows: int = 250_000) -> None:
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.flush_rows = flush_rows
        self.buffers = {name: new_columns(schema) for name, schema in TABLES.items()}
        self.writers: dict = {}

    def add(self, fa) -> None:
        _extend_rows(self.buffers["files"], [fa.file])
        _extend_columns(self.buffers["ast_nodes"], fa.ast)
        _extend_rows(self.buffers["functions"], fa.functions)
        _extend_columns(self.buffers["cfg_nodes"], fa.cfg_nodes)
        _extend_columns(self.buffers["cfg_edges"], fa.cfg_edges)
        _extend_rows(self.buffers["timings"], [fa.timings])
        _extend_rows(self.buffers["cfg_violations"], fa.violations)
        for name, buffer in self.buffers.items():
            if len(next(iter(buffer.values()))) >= self.flush_rows:
                self._flush(name)

    def _writer(self, name: str) -> pq.ParquetWriter:
        if name not in self.writers:
            self.writers[name] = pq.ParquetWriter(
                self.out / f"{name}.parquet", arrow_schema(TABLES[name]), compression="zstd"
            )
        return self.writers[name]

    def _flush(self, name: str) -> None:
        buffer = self.buffers[name]
        table = pa.table(buffer, schema=arrow_schema(TABLES[name]))
        self._writer(name).write_table(table)
        self.buffers[name] = new_columns(TABLES[name])

    def close(self) -> None:
        for name, buffer in self.buffers.items():
            if len(next(iter(buffer.values()))) or name not in self.writers:
                self._flush(name)
        for writer in self.writers.values():
            writer.close()
        self.writers.clear()
