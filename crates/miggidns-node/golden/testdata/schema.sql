CREATE TABLE "zones" (
	"name" varchar NOT NULL PRIMARY KEY,
	"serial" integer NOT NULL DEFAULT 0,
	"refresh" integer DEFAULT 0,
	"retry" integer DEFAULT 0,
	"expire" integer DEFAULT 0,
	"min_ttl" integer DEFAULT 0
);
CREATE TABLE "records" (
	"id" varchar PRIMARY KEY,
	"name" varchar,
	"zone_name" varchar,
	"type" integer,
	"data" varchar,
	"ttl" integer,
	FOREIGN KEY ("zone_name") REFERENCES "zones" ("name") ON DELETE CASCADE
);
CREATE INDEX "records_zone_name_name" ON "records" ("zone_name", "name");
