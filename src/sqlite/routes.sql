CREATE TABLE IF NOT EXISTS binding (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    local TEXT NOT NULL, peer TEXT NOT NULL
                ) STRICT;
                CREATE TABLE IF NOT EXISTS ownership (
                    session TEXT PRIMARY KEY, node TEXT NOT NULL
                ) STRICT;
