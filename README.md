This extension protects execution against unsecure search_path setting

Usage:
------

    load 'pg_search_path_guard'
    
    set search_path to public, pg_catalog;
    select 1; -- fails

