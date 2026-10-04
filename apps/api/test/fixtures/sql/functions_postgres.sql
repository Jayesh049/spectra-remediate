-- Fixtures for PostgreSQL functions (coverage wave 1).
CREATE OR REPLACE FUNCTION count_rows(p_table text, p_filter text)
RETURNS bigint AS $$
DECLARE
    v_sql text;
    v_count bigint;
BEGIN
    v_sql := 'SELECT count(*) FROM ' || p_table || ' WHERE ' || p_filter;
    -- ruleid: aise.sql.sqli.dynamic-sql
    EXECUTE v_sql INTO v_count;
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION count_rows_safely(p_table text, p_status text)
RETURNS bigint AS $$
DECLARE
    v_count bigint;
BEGIN
    -- ok: aise.sql.sqli.dynamic-sql
    EXECUTE format('SELECT count(*) FROM %I WHERE status = %L', p_table, p_status) INTO v_count;
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION count_by_format(p_table text)
RETURNS bigint AS $$
DECLARE
    v_count bigint;
BEGIN
    -- ruleid: aise.sql.sqli.dynamic-sql
    EXECUTE format('SELECT count(*) FROM %s', p_table) INTO v_count;
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;
