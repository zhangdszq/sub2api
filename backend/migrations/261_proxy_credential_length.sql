-- Only widen bounded columns. Keep text and any larger custom limits intact.
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE
    col_name text;
BEGIN
    FOR col_name IN
        SELECT column_name FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'proxies'
          AND column_name IN ('username', 'password')
          AND data_type = 'character varying' AND character_maximum_length < 512
    LOOP
        EXECUTE format('ALTER TABLE %I.proxies ALTER COLUMN %I TYPE varchar(512)', current_schema(), col_name);
    END LOOP;
END $$;
