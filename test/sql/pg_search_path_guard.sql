LOAD 'pg_search_path_guard';

SET SEARCH_PATH TO public, pg_catalog;

-- should to fail
SELECT 1 + 1;

