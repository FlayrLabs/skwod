//! The two migration folders describe ONE schema: the server's SQL is the same on both
//! databases, so a migration written for one of them only breaks every host on the other.

use std::collections::BTreeMap;

/// What is in the schema: (table, column) → the kind of value it holds and whether it may be NULL.
type Schema = BTreeMap<(String, String), (&'static str, bool)>;

fn files(m: &sqlx::migrate::Migrator) -> Vec<(i64, String)> {
    m.iter().map(|m| (m.version, m.description.to_string())).collect()
}

/// Needs no database, so it runs everywhere: the same migrations are in both folders, and every
/// column one of them adds is added by its counterpart.
#[test]
fn both_migration_folders_carry_the_same_migrations() {
    let (sqlite, postgres) = (sqlx::migrate!("./migrations"), sqlx::migrate!("./migrations-postgres"));
    assert_eq!(files(&sqlite), files(&postgres), "a migration exists for one database only");
    // (Up to 18 some rebuild a table on SQLite where PostgreSQL alters it: the test below compares
    // what they end in. One written that way from here on needs an exception here.)
    for (s, p) in sqlite.iter().zip(postgres.iter()).filter(|(s, _)| s.version > 18) {
        assert_eq!(added(&s.sql), added(&p.sql), "migration {} adds different columns on the two databases", s.version);
    }
}

/// The `(table, column)`s a migration adds with `ALTER TABLE … ADD COLUMN`.
fn added(sql: &str) -> std::collections::BTreeSet<(String, String)> {
    let sql: String = sql.lines().map(|l| l.split("--").next().unwrap_or("")).collect::<Vec<_>>().join(" ");
    let words: Vec<String> = sql.split_whitespace().map(|w| w.trim_matches(|c| c == ';' || c == ',').to_ascii_lowercase()).collect();
    let mut out = std::collections::BTreeSet::new();
    let mut table = String::new();
    for (i, w) in words.iter().enumerate() {
        let next = |n: usize| words.get(i + n).cloned().unwrap_or_default();
        if w == "alter" && next(1) == "table" {
            table = next(2);
        } else if w == "add" && next(1) == "column" {
            out.insert((table.clone(), next(2)));
        }
    }
    out
}

/// The real thing: both folders applied to a real database of their kind end in the same tables
/// and columns. The PostgreSQL half needs `SKWOD_TEST_POSTGRES` (see `tests.rs`).
#[tokio::test]
async fn both_migration_folders_end_in_the_same_schema() {
    sqlx::any::install_default_drivers();
    let sqlite = sqlite_schema().await;
    assert!(sqlite.contains_key(&("sessions".into(), "token_hash".into())) && sqlite.len() > 300, "the schema was read: {}", sqlite.len());
    let Ok(admin) = std::env::var("SKWOD_TEST_POSTGRES") else {
        eprintln!("SKIPPED on SQLite alone: the PostgreSQL schema needs SKWOD_TEST_POSTGRES");
        return;
    };
    let postgres = postgres_schema(&admin).await;
    let only_sqlite: Vec<_> = sqlite.iter().filter(|(k, v)| postgres.get(k) != Some(v)).collect();
    let only_postgres: Vec<_> = postgres.iter().filter(|(k, v)| sqlite.get(k) != Some(v)).collect();
    assert!(only_sqlite.is_empty() && only_postgres.is_empty(), "SQLite has {only_sqlite:#?}\nPostgreSQL has {only_postgres:#?}");
}

async fn sqlite_schema() -> Schema {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let rows: Vec<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT m.name, c.name, c.type, c.\"notnull\", c.pk FROM sqlite_master m JOIN pragma_table_info(m.name) c
          WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' AND m.name <> '_sqlx_migrations'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    rows.into_iter().map(|(t, c, ty, notnull, pk)| ((t, c), (kind(&ty), notnull == 0 && pk == 0))).collect()
}

async fn postgres_schema(admin: &str) -> Schema {
    let pool = crate::tests::postgres_pool(admin).await;
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text, data_type::text, is_nullable::text FROM information_schema.columns
          WHERE table_schema = 'public' AND table_name <> '_sqlx_migrations'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    rows.into_iter().map(|(t, c, ty, nullable)| ((t, c), (kind(&ty), nullable == "YES"))).collect()
}

fn kind(ty: &str) -> &'static str {
    match ty.to_ascii_lowercase().as_str() {
        "blob" | "bytea" => "bytes",
        "text" => "text",
        t if t.contains("int") => "integer",
        "real" | "double precision" => "real",
        other => panic!("a column type this test does not know: {other}"),
    }
}

/// Build 52: beyond tables and columns — the two folders also end in the same column DEFAULTS,
/// the same INDEXES (name, table, columns, unique, partial or not) and the same FOREIGN KEYS
/// (columns, referenced table and columns, ON DELETE). The PostgreSQL half needs
/// `SKWOD_TEST_POSTGRES`; the CI runs it.
#[tokio::test]
async fn both_migration_folders_end_in_the_same_defaults_indexes_and_constraints() {
    sqlx::any::install_default_drivers();
    let sqlite = sqlite_details().await;
    assert!(sqlite.iter().any(|d| d.starts_with("index idx_sessions_successor ")), "the details were read: {}", sqlite.len());
    let count = |kind: &str| sqlite.iter().filter(|d| d.starts_with(kind)).count();
    eprintln!("defaults {} indexes {} unique {} primary keys {} foreign keys {}", count("default "), count("index "), count("unique "), count("primary key "), count("foreign key "));
    assert!(count("index ") > 30 && count("foreign key ") > 50 && count("primary key ") > 50, "every kind was read");
    assert!(sqlite.contains("foreign key push_registrations(session_hash) -> sessions(token_hash) on delete cascade"), "{sqlite:#?}");
    assert!(sqlite.contains("unique push_registrations(session_hash)"));
    let Ok(admin) = std::env::var("SKWOD_TEST_POSTGRES") else {
        eprintln!("SKIPPED on SQLite alone: the PostgreSQL schema needs SKWOD_TEST_POSTGRES");
        return;
    };
    let postgres = postgres_details(&admin).await;
    let only_sqlite: Vec<_> = sqlite.difference(&postgres).collect();
    let only_postgres: Vec<_> = postgres.difference(&sqlite).collect();
    assert!(only_sqlite.is_empty() && only_postgres.is_empty(), "SQLite has {only_sqlite:#?}\nPostgreSQL has {only_postgres:#?}");
}

type Details = std::collections::BTreeSet<String>;

/// A default as both databases agree to spell it: no casts, no outer parentheses or quotes.
fn default_value(raw: Option<&str>) -> String {
    let Some(mut v) = raw.map(str::trim) else { return "none".into() };
    // "Now, in milliseconds" is spelled per dialect.
    let lower = v.to_ascii_lowercase();
    if lower.contains("strftime('%s','now')") || lower.contains("extract(epoch from now())") {
        return "<now in ms>".into();
    }
    if let Some((value, _cast)) = v.split_once("::") {
        v = value;
    }
    let mut v = v.trim().to_string();
    while v.starts_with('(') && v.ends_with(')') {
        v = v[1..v.len() - 1].trim().to_string();
    }
    let v = v.trim_matches('\'').to_string();
    if v.eq_ignore_ascii_case("null") { "none".into() } else { v.to_ascii_lowercase() }
}

fn on_delete(raw: &str) -> String {
    match raw.to_ascii_uppercase().as_str() {
        "NO ACTION" | "RESTRICT" | "A" | "R" => "no action".into(),
        "CASCADE" | "C" => "cascade".into(),
        "SET NULL" | "N" => "set null".into(),
        "SET DEFAULT" | "D" => "set default".into(),
        other => other.to_ascii_lowercase(),
    }
}

async fn sqlite_details() -> Details {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let mut out = Details::new();
    let tables: Vec<String> = sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'").fetch_all(&pool).await.unwrap();
    for t in &tables {
        let cols: Vec<(String, Option<String>)> = sqlx::query_as("SELECT name, dflt_value FROM pragma_table_info(?)").bind(t).fetch_all(&pool).await.unwrap();
        for (c, d) in cols {
            out.insert(format!("default {t}.{c} = {}", default_value(d.as_deref())));
        }
        // Indexes the server named (the automatic ones behind PRIMARY KEY / UNIQUE are compared
        // as constraints, below).
        let indexes: Vec<(String, i64, String, i64)> = sqlx::query_as("SELECT name, \"unique\", origin, partial FROM pragma_index_list(?)").bind(t).fetch_all(&pool).await.unwrap();
        for (name, unique, origin, partial) in indexes {
            let cols: Vec<(i64, Option<String>)> = sqlx::query_as("SELECT seqno, name FROM pragma_index_info(?) ORDER BY seqno").bind(&name).fetch_all(&pool).await.unwrap();
            let cols: Vec<String> = cols.into_iter().map(|(_, c)| c.unwrap_or_else(|| "<expr>".into())).collect();
            match origin.as_str() {
                "c" => out.insert(format!("index {name} on {t}({}) unique={} partial={}", cols.join(","), unique != 0, partial != 0)),
                "u" => out.insert(format!("unique {t}({})", cols.join(","))),
                _ => out.insert(format!("primary key {t}({})", cols.join(","))),
            };
        }
        // A rowid table's INTEGER PRIMARY KEY has no index of its own.
        let pk: Vec<(String, i64)> = sqlx::query_as("SELECT name, pk FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk").bind(t).fetch_all(&pool).await.unwrap();
        if !pk.is_empty() {
            out.insert(format!("primary key {t}({})", pk.into_iter().map(|(c, _)| c).collect::<Vec<_>>().join(",")));
        }
        let fks: Vec<(i64, String, String, Option<String>, String)> = sqlx::query_as("SELECT id, \"table\", \"from\", \"to\", on_delete FROM pragma_foreign_key_list(?) ORDER BY id, seq").bind(t).fetch_all(&pool).await.unwrap();
        let mut grouped: std::collections::BTreeMap<i64, (String, Vec<String>, Vec<String>, String)> = Default::default();
        for (id, to_table, from, to, del) in fks {
            let e = grouped.entry(id).or_insert_with(|| (to_table.clone(), vec![], vec![], on_delete(&del)));
            e.1.push(from);
            e.2.push(to.unwrap_or_else(|| "<pk>".into()));
        }
        for (_, (to_table, from, to, del)) in grouped {
            out.insert(format!("foreign key {t}({}) -> {to_table}({}) on delete {del}", from.join(","), to.join(",")));
        }
    }
    out
}

async fn postgres_details(admin: &str) -> Details {
    let pool = crate::tests::postgres_pool(admin).await;
    let mut out = Details::new();
    let cols: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text, column_default::text FROM information_schema.columns
          WHERE table_schema = 'public' AND table_name <> '_sqlx_migrations'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for (t, c, d) in cols {
        out.insert(format!("default {t}.{c} = {}", default_value(d.as_deref())));
    }
    // Every index, with whether it backs a constraint (then it is compared as that constraint).
    let indexes: Vec<(String, String, bool, bool, bool, bool, String)> = sqlx::query_as(
        "SELECT i.relname::text, t.relname::text, ix.indisunique, ix.indisprimary, ix.indpred IS NOT NULL,
                EXISTS(SELECT 1 FROM pg_constraint c WHERE c.conindid = ix.indexrelid AND c.contype = 'u'),
                (SELECT string_agg(COALESCE(a.attname::text, '<expr>'), ',' ORDER BY k.n)
                   FROM unnest(ix.indkey) WITH ORDINALITY AS k(attnum, n)
                   LEFT JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum)
           FROM pg_index ix JOIN pg_class i ON i.oid = ix.indexrelid JOIN pg_class t ON t.oid = ix.indrelid
           JOIN pg_namespace ns ON ns.oid = t.relnamespace
          WHERE ns.nspname = 'public' AND t.relname <> '_sqlx_migrations'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for (name, t, unique, primary, partial, constraint, cols) in indexes {
        if primary {
            out.insert(format!("primary key {t}({cols})"));
        } else if constraint {
            out.insert(format!("unique {t}({cols})"));
        } else {
            out.insert(format!("index {name} on {t}({cols}) unique={unique} partial={partial}"));
        }
    }
    let fks: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT c.conrelid::regclass::text, c.confrelid::regclass::text,
                (SELECT string_agg(a.attname::text, ',' ORDER BY k.n) FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, n) JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum),
                (SELECT string_agg(a.attname::text, ',' ORDER BY k.n) FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum, n) JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum),
                c.confdeltype::text
           FROM pg_constraint c JOIN pg_namespace ns ON ns.oid = c.connamespace
          WHERE c.contype = 'f' AND ns.nspname = 'public'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for (t, to_table, from, to, del) in fks {
        out.insert(format!("foreign key {t}({from}) -> {to_table}({to}) on delete {}", on_delete(&del)));
    }
    out
}
