CREATE TABLE daily_counts (
  day TEXT NOT NULL,
  verdict TEXT NOT NULL,
  type TEXT NOT NULL,
  total INTEGER NOT NULL,
  PRIMARY KEY (day, verdict, type)
) WITHOUT ROWID;
