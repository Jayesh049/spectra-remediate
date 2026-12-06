import fs from 'node:fs';
import path from 'node:path';

const SCHEMA_REL = ['clickhouse', 'clickhouse_schema.sql'];

export function clickhouseSchemaPath(): string {
  return path.resolve(__dirname, '../../../', ...SCHEMA_REL);
}

/** DDL statements safe to run idempotently on store init. */
export function loadClickhouseSchemaStatements(): string[] {
  const file = clickhouseSchemaPath();
  const sql = fs.readFileSync(file, 'utf8');
  return sql
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !s.startsWith('--'));
}