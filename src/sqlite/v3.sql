CREATE TABLE operation_mode (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    mode TEXT NOT NULL CHECK(mode IN ('open','draining','frozen'))
) STRICT;
INSERT INTO operation_mode VALUES(1,'open');
