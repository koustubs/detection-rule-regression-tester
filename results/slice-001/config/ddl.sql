CREATE TABLE events (
  event_id TEXT NOT NULL PRIMARY KEY,
  source_product TEXT NOT NULL,
  source_category TEXT NOT NULL,
  event_code INTEGER,
  image TEXT COLLATE NOCASE,
  parent_image TEXT COLLATE NOCASE,
  command_line TEXT COLLATE NOCASE,
  user_name TEXT COLLATE NOCASE
) STRICT;
