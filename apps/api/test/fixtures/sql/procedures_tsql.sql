-- Fixtures for SQL Server stored procedures (coverage wave 1).
-- Every procedure below takes its values from whoever calls it.

CREATE PROCEDURE dbo.SearchCustomers
    @name NVARCHAR(100),
    @sortColumn NVARCHAR(50)
AS
BEGIN
    DECLARE @sql NVARCHAR(MAX);
    SET @sql = N'SELECT * FROM dbo.Customers WHERE Name LIKE ''%' + @name + N'%'' ORDER BY ' + @sortColumn;
    -- ruleid: aise.sql.sqli.dynamic-sql
    EXEC(@sql);
END
GO

CREATE PROCEDURE dbo.SearchCustomersSafely
    @name NVARCHAR(100),
    @sortColumn NVARCHAR(50)
AS
BEGIN
    DECLARE @sql NVARCHAR(MAX);
    -- The value travels as a parameter; the column name is quoted.
    SET @sql = N'SELECT * FROM dbo.Customers WHERE Name LIKE @pattern ORDER BY ' + QUOTENAME(@sortColumn);
    -- ok: aise.sql.sqli.dynamic-sql
    EXEC sp_executesql @sql, N'@pattern NVARCHAR(102)', @pattern = @name;
END
GO

CREATE PROCEDURE dbo.DeleteFromTable
    @table SYSNAME,
    @id INT
AS
BEGIN
    -- ruleid: aise.sql.sqli.dynamic-sql
    EXECUTE ('DELETE FROM ' + @table + ' WHERE Id = ' + CAST(@id AS NVARCHAR(20)));
END
GO

CREATE PROCEDURE dbo.GetById
    @id INT
AS
BEGIN
    -- An integer cannot carry SQL.
    -- ok: aise.sql.sqli.dynamic-sql
    EXEC('SELECT * FROM dbo.Orders WHERE Id = ' + CAST(@id AS NVARCHAR(20)));
END
GO

CREATE PROCEDURE dbo.RunReport
    @reportSql NVARCHAR(MAX)
AS
BEGIN
    -- ruleid: aise.sql.sqli.dynamic-sql
    EXEC sp_executesql @reportSql;
END
GO

CREATE PROCEDURE dbo.Archive
    @before DATE
AS
BEGIN
    -- ok: aise.sql.sqli.dynamic-sql
    EXEC dbo.ArchiveOrders @before;
END
GO
