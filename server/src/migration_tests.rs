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

/// Build 53: the two folders also end in the same CHECK constraints — per table, the same
/// conditions, compared after [`check_expr`] spells them one way. The PostgreSQL half needs
/// `SKWOD_TEST_POSTGRES`; the CI runs it.
#[tokio::test]
async fn both_migration_folders_end_in_the_same_check_constraints() {
    sqlx::any::install_default_drivers();
    let sqlite = sqlite_checks().await;
    assert!(sqlite.len() >= 18, "the checks were read: {sqlite:#?}");
    assert!(sqlite.contains("check channel_permission_overrides: role_id is not null or user_id is not null"), "{sqlite:#?}");
    let Ok(admin) = std::env::var("SKWOD_TEST_POSTGRES") else {
        eprintln!("SKIPPED on SQLite alone: the PostgreSQL schema needs SKWOD_TEST_POSTGRES");
        return;
    };
    let postgres = postgres_checks(&admin).await;
    assert_eq!(sqlite.len(), postgres.len(), "SQLite {sqlite:#?}\nPostgreSQL {postgres:#?}");
    let only_sqlite: Vec<_> = sqlite.difference(&postgres).collect();
    let only_postgres: Vec<_> = postgres.difference(&sqlite).collect();
    assert!(only_sqlite.is_empty() && only_postgres.is_empty(), "SQLite has {only_sqlite:#?}\nPostgreSQL has {only_postgres:#?}");
}

/// The normalizer makes the two dialects' spellings of one condition equal, and nothing more:
/// another value, another column or another operator stays different.
#[test]
fn check_expressions_compare_by_meaning_not_spelling() {
    let pg = "CHECK ((status = ANY (ARRAY['open'::text, 'resolved'::text])))";
    assert_eq!(check_expr("status IN ('open', 'resolved')"), check_expr(pg));
    assert_ne!(check_expr("status IN ('open', 'closed')"), check_expr(pg));
    assert_ne!(check_expr("status IN ('open')"), check_expr(pg));
    assert_eq!(check_expr("kdf IN ('argon2id')"), check_expr("CHECK ((kdf = 'argon2id'::text))"));
    assert_ne!(check_expr("kdf IN ('argon2id')"), check_expr("CHECK ((kdf = 'scrypt'::text))"));
    assert_ne!(check_expr("state IN ('open', 'resolved')"), check_expr(pg));
    assert_ne!(check_expr("status IN ('Open', 'resolved')"), check_expr(pg), "literals keep their case");
    assert_eq!(check_expr("role_id IS NOT NULL OR user_id IS NOT NULL"), check_expr("CHECK (((role_id IS NOT NULL) OR (user_id IS NOT NULL)))"));
    assert_eq!(
        check_expr("color IS NULL OR (length(color) = 7 AND substr(color, 1, 1) = '#')"),
        check_expr("CHECK (((color IS NULL) OR ((length(color) = 7) AND (substr(color, 1, 1) = '#'::text))))")
    );
    assert_ne!(check_expr("total_size > 0"), check_expr("CHECK ((total_size >= 0))"));
    // Grouping is meaning (review L5): AND binds tighter than OR, and parentheses can change that.
    assert_ne!(check_expr("a OR (b AND c)"), check_expr("(a OR b) AND c"));
    assert_eq!(check_expr("a OR (b AND c)"), check_expr("CHECK ((a OR (b AND c)))"));
    assert_eq!(check_expr("a OR b AND c"), check_expr("a OR (b AND c)"));
    assert_eq!(check_expr("(a OR b) AND c"), check_expr("CHECK (((a OR b) AND c))"));
    assert_ne!(check_expr("NOT (a AND b)"), check_expr("NOT a AND b"));
    assert_ne!(check_expr("x = (1 + 2) * 3"), check_expr("x = 1 + (2 * 3)"));
    assert_eq!(check_expr("requires_approval IN (0, 1)"), check_expr("CHECK ((requires_approval = ANY (ARRAY[0, 1])))"));
    assert_eq!(check_expr("requires_approval IN (0, 1)"), check_expr("CHECK ((requires_approval = ANY (ARRAY[(0)::bigint, (1)::bigint])))"));
    // CHECK clauses out of a CREATE TABLE, comments and strings included.
    let sql = "CREATE TABLE t (\n  a TEXT CHECK (a IN ('x', 'CHECK (no)')), -- CHECK (a comment)\n  b INTEGER,\n  CHECK (b > 0)\n)";
    assert_eq!(check_clauses(sql), vec!["a IN ('x', 'CHECK (no)')".to_string(), "b > 0".to_string()]);
}

/// The CHECK conditions in a `CREATE TABLE` statement (column and table constraints), in order.
fn check_clauses(sql: &str) -> Vec<String> {
    // Comments out first (outside strings).
    let mut text = String::new();
    let (mut in_str, mut chars) = (false, sql.chars().peekable());
    while let Some(c) = chars.next() {
        if c == '\'' {
            in_str = !in_str;
        } else if !in_str && c == '-' && chars.peek() == Some(&'-') {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            text.push('\n');
            continue;
        }
        text.push(c);
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut in_str) = (0, false);
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\'' {
            in_str = !in_str;
        } else if !in_str
            && text[i..].len() >= 5
            && text[i..i + 5].eq_ignore_ascii_case("check")
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && bytes.get(i + 5).is_some_and(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
        {
            let open = i + 5 + text[i + 5..].find('(').expect("CHECK (…)");
            let (mut depth, mut j, mut s) = (0, open, false);
            loop {
                match bytes[j] {
                    b'\'' => s = !s,
                    b'(' if !s => depth += 1,
                    b')' if !s => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            out.push(text[open + 1..j].trim().to_string());
            i = j;
        }
        i += 1;
    }
    out
}

/// One spelling of a condition: PostgreSQL's `x = ANY (ARRAY[…])` as `x IN (…)`, casts gone,
/// keywords and names lower case (string literals as they are), then parsed and printed with
/// only the parentheses its grouping needs (AND before OR; a call's and an IN list's kept).
fn check_expr(raw: &str) -> String {
    let raw = raw.trim();
    let raw = if raw.len() > 5 && raw[..5].eq_ignore_ascii_case("check") { &raw[5..] } else { raw };
    // Lower case outside strings; casts out.
    let mut lowered = String::new();
    let mut in_str = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            in_str = !in_str;
            lowered.push(c);
        } else if in_str {
            lowered.push(c);
        } else if c == ':' && chars.peek() == Some(&':') {
            chars.next();
            let mut ty = String::new();
            while let Some(&n) = chars.peek() {
                if n.is_ascii_alphanumeric() || n == '_' || ((n == ' ') && matches!(ty.as_str(), "character" | "double")) {
                    ty.push(n);
                    chars.next();
                } else {
                    break;
                }
            }
        } else {
            lowered.push(c.to_ascii_lowercase());
        }
    }
    let mut s = lowered;
    while let Some(at) = s.find("= any (array[") {
        let end = at + s[at..].find("])").expect("= ANY (ARRAY[…])");
        let list = s[at + "= any (array[".len()..end].to_string();
        s.replace_range(at..end + 2, &format!(" in ({list})"));
    }
    // A one-value list is an equality (PostgreSQL stores `x IN ('a')` as `x = 'a'`).
    let mut from = 0;
    while let Some(found) = s[from..].find(" in (") {
        let at = from + found;
        let open = at + " in (".len();
        // The list's own closing parenthesis (values may carry their own, as `(0)`).
        let (mut depth, mut quoted, mut close, mut single) = (1, false, open, true);
        for (i, c) in s[open..].char_indices() {
            match c {
                '\'' => quoted = !quoted,
                '(' if !quoted => depth += 1,
                ')' if !quoted => {
                    depth -= 1;
                    if depth == 0 {
                        close = open + i;
                        break;
                    }
                }
                ',' if !quoted && depth == 1 => single = false,
                _ => {}
            }
        }
        let list = s[open..close].to_string();
        if single {
            s.replace_range(at..=close, &format!(" = {list}"));
        }
        from = at + 1;
    }
    // Parsed, and printed back with the parentheses the meaning needs and no others (build 53,
    // review L5: dropping every parenthesis made `a OR (b AND c)` equal `(a OR b) AND c`).
    let tokens = check_tokens(&s);
    let mut at = 0;
    let e = parse_or(&tokens, &mut at);
    assert_eq!(at, tokens.len(), "a CHECK expression parsed to its end: {raw}");
    print_expr(&e)
}

/// A boolean expression: the operators that decide grouping, and everything else as text.
#[derive(Debug)]
enum Expr {
    Or(Vec<Expr>),
    And(Vec<Expr>),
    Not(Box<Expr>),
    Atom(String),
}

fn check_tokens(s: &str) -> Vec<String> {
    let (mut out, mut chars) = (Vec::new(), s.chars().peekable());
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '\'' {
            let mut t = String::from(chars.next().unwrap());
            for n in chars.by_ref() {
                t.push(n);
                if n == '\'' {
                    break;
                }
            }
            out.push(t);
        } else if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
            let mut t = String::new();
            while let Some(&n) = chars.peek().filter(|n| n.is_ascii_alphanumeric() || **n == '_' || **n == '.') {
                t.push(n);
                chars.next();
            }
            out.push(t);
        } else if matches!(c, '(' | ')' | ',') {
            out.push(chars.next().unwrap().to_string());
        } else {
            let mut t = String::new();
            while let Some(&n) = chars.peek().filter(|n| !(n.is_whitespace() || n.is_ascii_alphanumeric() || matches!(n, '_' | '.' | '\'' | '(' | ')' | ','))) {
                t.push(n);
                chars.next();
            }
            out.push(t);
        }
    }
    out
}

fn parse_or(t: &[String], at: &mut usize) -> Expr {
    let mut items = vec![parse_and(t, at)];
    while t.get(*at).is_some_and(|w| w == "or") {
        *at += 1;
        items.push(parse_and(t, at));
    }
    // `a OR (b OR c)` is `(a OR b) OR c`: one level.
    let flat: Vec<Expr> = items.into_iter().flat_map(|e| if let Expr::Or(xs) = e { xs } else { vec![e] }).collect();
    if flat.len() == 1 { flat.into_iter().next().unwrap() } else { Expr::Or(flat) }
}

fn parse_and(t: &[String], at: &mut usize) -> Expr {
    let mut items = vec![parse_not(t, at)];
    while t.get(*at).is_some_and(|w| w == "and") {
        *at += 1;
        items.push(parse_not(t, at));
    }
    let flat: Vec<Expr> = items.into_iter().flat_map(|e| if let Expr::And(xs) = e { xs } else { vec![e] }).collect();
    if flat.len() == 1 { flat.into_iter().next().unwrap() } else { Expr::And(flat) }
}

fn parse_not(t: &[String], at: &mut usize) -> Expr {
    if t.get(*at).is_some_and(|w| w == "not") {
        *at += 1;
        return Expr::Not(Box::new(parse_not(t, at)));
    }
    // A comparison, a function call, a value: up to the next AND/OR or the enclosing `)`/`,`.
    let mut parts: Vec<Result<String, Expr>> = Vec::new();
    while let Some(w) = t.get(*at).filter(|w| !matches!(w.as_str(), "and" | "or" | ")" | ",")) {
        *at += 1;
        if w != "(" {
            parts.push(Ok(w.clone()));
            continue;
        }
        let call = matches!(parts.last(), Some(Ok(p)) if p.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'));
        if call {
            // A function's arguments or an IN list: kept as they are, each one normalised.
            let mut args = Vec::new();
            loop {
                if t.get(*at).is_some_and(|w| w == ")") {
                    break;
                }
                args.push(print_expr(&parse_or(t, at)));
                if t.get(*at).is_some_and(|w| w == ",") {
                    *at += 1;
                }
            }
            *at += 1;
            parts.push(Ok(format!("({})", args.join(", "))));
        } else {
            let inner = parse_or(t, at);
            assert_eq!(t.get(*at).map(String::as_str), Some(")"), "balanced parentheses");
            *at += 1;
            parts.push(Err(inner));
        }
    }
    // A parenthesised whole is only grouping.
    if parts.len() == 1 && parts[0].is_err() {
        return parts.pop().unwrap().unwrap_err();
    }
    let text: Vec<String> = parts
        .into_iter()
        .map(|p| match p {
            Ok(w) => w,
            // `(0)` is `0`; anything larger keeps its parentheses inside a comparison.
            Err(Expr::Atom(a)) if !a.contains(' ') => a,
            Err(e) => format!("({})", print_expr(&e)),
        })
        .collect();
    Expr::Atom(text.join(" "))
}

fn print_expr(e: &Expr) -> String {
    let child = |x: &Expr, parent_is_and: bool| match x {
        Expr::Or(_) if parent_is_and => format!("({})", print_expr(x)),
        _ => print_expr(x),
    };
    match e {
        Expr::Or(xs) => xs.iter().map(|x| child(x, false)).collect::<Vec<_>>().join(" or "),
        Expr::And(xs) => xs.iter().map(|x| child(x, true)).collect::<Vec<_>>().join(" and "),
        Expr::Not(x) => match **x {
            Expr::Atom(ref a) => format!("not {a}"),
            _ => format!("not ({})", print_expr(x)),
        },
        Expr::Atom(a) => a.clone(),
    }
}

async fn sqlite_checks() -> Details {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let tables: Vec<(String, String)> =
        sqlx::query_as("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'").fetch_all(&pool).await.unwrap();
    let mut out = Details::new();
    for (t, sql) in tables {
        for c in check_clauses(&sql) {
            assert!(out.insert(format!("check {t}: {}", check_expr(&c))), "the same check twice on {t}: {c}");
        }
    }
    out
}

async fn postgres_checks(admin: &str) -> Details {
    let pool = crate::tests::postgres_pool(admin).await;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.conrelid::regclass::text, pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_namespace ns ON ns.oid = c.connamespace
          WHERE c.contype = 'c' AND ns.nspname = 'public'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut out = Details::new();
    for (t, def) in rows {
        assert!(out.insert(format!("check {t}: {}", check_expr(&def))), "the same check twice on {t}: {def}");
    }
    out
}

/// 0.56.3 build 73 rewrote migration 0025 (build 72, TestFlight only, had a first version that
/// made roles level). Every Mac that hosted with build 72 applied that one, and sqlx refuses to
/// start once an applied migration's text changes: that exact record is taken for the new one.
/// Any other mismatch still stops the server.
#[tokio::test]
async fn a_host_that_applied_build_72s_0025_still_starts() {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    let migrator = sqlx::migrate!("./migrations");
    migrator.run(&pool).await.unwrap();
    let set = |checksum: Vec<u8>| {
        let pool = pool.clone();
        async move { sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 25").bind(checksum).execute(&pool).await.unwrap() }
    };
    let build72 = sqlx::migrate::Migration::new(25, "ranked role default".into(), sqlx::migrate::MigrationType::Simple, crate::MIGRATION_0025_BUILD72.into(), false);
    set(build72.checksum.to_vec()).await;
    assert!(migrator.run(&pool).await.is_err(), "sqlx refuses a migration whose text changed");
    crate::adopt_reworked_0025_sqlite(&pool, &migrator).await.unwrap();
    migrator.run(&pool).await.expect("a build 72 host starts");
    // Anything else is still refused.
    set(vec![0u8; 48]).await;
    crate::adopt_reworked_0025_sqlite(&pool, &migrator).await.unwrap();
    assert!(migrator.run(&pool).await.is_err());
    // A fresh database (no record yet) is untouched.
    let fresh = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    crate::adopt_reworked_0025_sqlite(&fresh, &migrator).await.unwrap();
    migrator.run(&fresh).await.unwrap();
}

/// The same on PostgreSQL (needs `SKWOD_TEST_POSTGRES`).
#[tokio::test]
async fn a_postgres_host_that_applied_build_72s_0025_still_starts() {
    let Ok(admin) = std::env::var("SKWOD_TEST_POSTGRES") else {
        eprintln!("SKIPPED on SQLite alone: needs SKWOD_TEST_POSTGRES");
        return;
    };
    sqlx::any::install_default_drivers();
    let name = format!("skwod_test_{}", crate::state::new_id().replace('-', "").to_lowercase());
    let maintenance = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&admin).await.unwrap();
    sqlx::query(&format!("CREATE DATABASE {name}")).execute(&maintenance).await.unwrap();
    maintenance.close().await;
    let url = format!("{}/{name}", admin.rsplit_once('/').unwrap().0);
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
    let migrator = sqlx::migrate!("./migrations-postgres");
    migrator.run(&pool).await.unwrap();
    let build72 = sqlx::migrate::Migration::new(25, "ranked role default".into(), sqlx::migrate::MigrationType::Simple, crate::MIGRATION_0025_BUILD72.into(), false);
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 25").bind(build72.checksum.to_vec()).execute(&pool).await.unwrap();
    assert!(migrator.run(&pool).await.is_err(), "sqlx refuses a migration whose text changed");
    crate::adopt_reworked_0025_pg(&pool, &migrator).await.unwrap();
    migrator.run(&pool).await.expect("a build 72 host starts");
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 25").bind(vec![0u8; 48]).execute(&pool).await.unwrap();
    crate::adopt_reworked_0025_pg(&pool, &migrator).await.unwrap();
    assert!(migrator.run(&pool).await.is_err(), "anything else is still refused");
    pool.close().await;
}

/// A build 72 SQLite host is already at the newest version, so `copy_before_migrating` takes no
/// copy; one is taken before its 0025 record is rewritten, and the server then opens.
#[tokio::test]
async fn a_build_72_sqlite_host_gets_a_copy_before_its_record_is_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    crate::ensure_data_dir(&dir.path().to_path_buf()).unwrap();
    crate::open_db(dir.path(), None).await.unwrap().close().await;
    let build72 = sqlx::migrate::Migration::new(25, "ranked role default".into(), sqlx::migrate::MigrationType::Simple, crate::MIGRATION_0025_BUILD72.into(), false);
    {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect(&format!("sqlite://{}", dir.path().join("skwod.db").display())).await.unwrap();
        sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 25").bind(build72.checksum.to_vec()).execute(&pool).await.unwrap();
        pool.close().await;
    }
    let copies = |dir: &std::path::Path| std::fs::read_dir(dir.join("snapshots")).map(|d| d.filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains("rewrite")).count()).unwrap_or(0);
    assert_eq!(copies(dir.path()), 0);
    crate::open_db(dir.path(), None).await.expect("a build 72 host opens").close().await;
    assert_eq!(copies(dir.path()), 1, "a copy was kept before the rewrite");
    // Next start: nothing to rewrite, no further copy.
    crate::open_db(dir.path(), None).await.unwrap().close().await;
    assert_eq!(copies(dir.path()), 1);
}

/// The migrations a build 72 host has applied: up to 25, with 25 as build 72 shipped it.
fn build_72s(ours: &sqlx::migrate::Migrator) -> sqlx::migrate::Migrator {
    let migrations = ours
        .iter()
        .filter(|m| m.version <= 25)
        .map(|m| match m.version {
            25 => sqlx::migrate::Migration::new(25, "ranked role default".into(), sqlx::migrate::MigrationType::Simple, crate::MIGRATION_0025_BUILD72.into(), false),
            _ => m.clone(),
        })
        .collect::<Vec<_>>();
    assert_eq!(migrations.last().unwrap().version, 25);
    sqlx::migrate::Migrator { migrations: migrations.into(), ..sqlx::migrate::Migrator::DEFAULT }
}

/// A skwod on that host: a member with an override, and someone who left and still has theirs
/// (two, the first of which applied), as well as one that only allowed.
const BUILD_72_SEED: &[&str] = &[
    "INSERT INTO users (id, password_hash, created_at, updated_at) VALUES ('u1', 'x', 1, 1), ('u2', 'x', 1, 1), ('u3', 'x', 1, 1), ('u4', 'x', 1, 1)",
    "INSERT INTO profiles (id, username) VALUES ('u1', 'owner'), ('u2', 'stays'), ('u3', 'left'), ('u4', 'gone')",
    "INSERT INTO servers (id, owner_id, name_ciphertext, created_at, updated_at) VALUES ('sv', 'u1', x'00', 1, 1)",
    "INSERT INTO server_members (id, server_id, user_id, created_at, updated_at) VALUES ('m1', 'sv', 'u1', 1, 1), ('m2', 'sv', 'u2', 1, 1)",
    "INSERT INTO channels (id, server_id, name_ciphertext) VALUES ('ch', 'sv', x'00')",
    "INSERT INTO roles (id, server_id, name_ciphertext, permissions, is_default, position) VALUES ('r', 'sv', x'00', 0, 0, 1)",
    "INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ('o1', 'ch', NULL, 'u2', 0, 128, 1, 1), ('o2', 'ch', NULL, 'u3', 0, 64, 1, 7), ('o3', 'ch', NULL, 'u3', 0, 512, 1, 1), ('o4', 'ch', NULL, 'u4', 128, 0, 1, 1), ('o5', 'ch', 'r', NULL, 0, 256, 1, 1)",
];

/// What the upgrade leaves behind, on either database.
async fn assert_upgraded(db: &crate::state::Db, ours: &sqlx::migrate::Migrator) {
    let applied: Vec<(i64, Vec<u8>)> = sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version").fetch_all(db).await.unwrap();
    let wanted: Vec<(i64, Vec<u8>)> = ours.iter().map(|m| (m.version, m.checksum.to_vec())).collect();
    assert_eq!(applied, wanted, "every migration applied, 25 recorded as the new one");
    assert_eq!(wanted.last().unwrap().0, 50);
    let overrides: Vec<String> = sqlx::query_scalar("SELECT id FROM channel_permission_overrides ORDER BY id").fetch_all(db).await.unwrap();
    assert_eq!(overrides, ["o1", "o5"], "members' and roles' stay; those of people who left go");
    let carried: Vec<(String, String, String, i64, i64)> = sqlx::query_as("SELECT server_id, user_id, channel_id, deny, created_at FROM carried_denials").fetch_all(db).await.unwrap();
    assert_eq!(carried, [("sv".into(), "u3".into(), "ch".into(), 64, 7)], "what the one who left was denied");
}

/// The whole upgrade of a build 72 host as it happens: 25 applied (build 72's), 50 pending. One
/// start takes ONE copy, of the database before anything was rewritten, then migrates.
#[tokio::test]
async fn a_build_72_host_upgrades() {
    sqlx::any::install_default_drivers();
    let dir = tempfile::tempdir().unwrap();
    crate::ensure_data_dir(&dir.path().to_path_buf()).unwrap();
    let ours = sqlx::migrate!("./migrations");
    let old = build_72s(&ours);
    {
        let options = sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("skwod.db")).create_if_missing(true);
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect_with(options).await.unwrap();
        old.run(&pool).await.unwrap();
        for sql in BUILD_72_SEED {
            sqlx::query(sql).execute(&pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        // Rows whose account or skwod is gone (an old SQLite file may hold some: foreign keys are
        // off unless a connection asks for them) do not stop the host from starting.
        for sql in [
            "PRAGMA foreign_keys = OFF",
            "INSERT INTO channels (id, server_id, name_ciphertext) VALUES ('lost', 'no-such-skwod', x'00')",
            "INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ('o6', 'ch', NULL, 'no-such-account', 0, 64, 1, 1), ('o7', 'lost', NULL, 'u3', 0, 64, 1, 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        pool.close().await;
    }
    let db = crate::open_db(dir.path(), None).await.expect("a build 72 host opens");
    assert_upgraded(&db, &ours).await;
    db.close().await;
    let copies = || -> Vec<std::path::PathBuf> { std::fs::read_dir(dir.path().join("snapshots")).unwrap().filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "db")).collect() };
    let taken = copies();
    assert_eq!(taken.len(), 1, "one copy, not two of the same: {taken:?}");
    let copy = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect(&format!("sqlite://{}", taken[0].display())).await.unwrap();
    let (version, checksum): (i64, Vec<u8>) = sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version DESC LIMIT 1").fetch_one(&copy).await.unwrap();
    assert_eq!((version, checksum.as_slice()), (25, &*old.iter().last().unwrap().checksum), "the copy is from before the rewrite");
    copy.close().await;
    // The next start changes nothing and copies nothing.
    crate::open_db(dir.path(), None).await.unwrap().close().await;
    assert_eq!(copies(), taken);
}

/// The same on PostgreSQL (needs `SKWOD_TEST_POSTGRES`; no local copy there).
#[tokio::test]
async fn a_build_72_postgres_host_upgrades() {
    let Ok(admin) = std::env::var("SKWOD_TEST_POSTGRES") else {
        eprintln!("SKIPPED on SQLite alone: needs SKWOD_TEST_POSTGRES");
        return;
    };
    sqlx::any::install_default_drivers();
    let name = format!("skwod_test_{}", crate::state::new_id().replace('-', "").to_lowercase());
    let maintenance = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&admin).await.unwrap();
    sqlx::query(&format!("CREATE DATABASE {name}")).execute(&maintenance).await.unwrap();
    maintenance.close().await;
    let url = format!("{}/{name}", admin.rsplit_once('/').unwrap().0);
    let ours = sqlx::migrate!("./migrations-postgres");
    {
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
        build_72s(&ours).run(&pool).await.unwrap();
        for sql in BUILD_72_SEED {
            sqlx::query(&crate::tests::pg(sql)).execute(&pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        pool.close().await;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = crate::open_db(dir.path(), Some(&url)).await.expect("a build 72 host opens");
    assert_upgraded(&db, &ours).await;
    db.close().await;
}
