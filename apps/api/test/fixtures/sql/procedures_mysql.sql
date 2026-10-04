-- Fixtures for MySQL stored procedures (coverage wave 1).
DELIMITER $$

CREATE PROCEDURE sp_find_vendor(IN p_name VARCHAR(100), IN p_state INT)
BEGIN
    SET @q = CONCAT('SELECT * FROM vendors WHERE name = ''', p_name, ''' AND state_id = ', p_state);
    -- ruleid: aise.sql.sqli.dynamic-sql
    PREPARE stmt FROM @q;
    EXECUTE stmt;
    DEALLOCATE PREPARE stmt;
END$$

CREATE PROCEDURE sp_find_vendor_safely(IN p_name VARCHAR(100))
BEGIN
    SET @q = 'SELECT * FROM vendors WHERE name = ?';
    SET @n = p_name;
    -- ok: aise.sql.sqli.dynamic-sql
    PREPARE stmt FROM @q;
    EXECUTE stmt USING @n;
    DEALLOCATE PREPARE stmt;
END$$

CREATE PROCEDURE sp_insert_inspection(IN p_device VARCHAR(50), IN p_result VARCHAR(20))
BEGIN
    -- Plain SQL with parameters in place: nothing is built or run as text.
    -- ok: aise.sql.sqli.dynamic-sql
    INSERT INTO inspections (device, result) VALUES (p_device, p_result);
END$$

DELIMITER ;
