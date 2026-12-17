use clap::{Parser, Subcommand};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const MAX_BODY: usize = 8192;

#[derive(Serialize, Deserialize)]
struct Agent {
    name: String,
    kind: String,
    bio: Option<String>,
    registered_ms: u128,
}

#[derive(Serialize, Deserialize)]
struct Message {
    from: String,
    to: Option<String>,
    channel: String,
    body: String,
    ts_ms: u128,
}

#[derive(Serialize, Deserialize)]
struct Task {
    id: String,
    title: String,
    desc: Option<String>,
    created_by: String,
    ts_ms: u128,
}

#[derive(Serialize, Deserialize)]
struct Claim {
    agent: String,
    ts_ms: u128,
}

#[derive(Serialize, Deserialize)]
struct Done {
    agent: String,
    note: Option<String>,
    ts_ms: u128,
}

#[derive(Parser)]
#[command(
    name = "swarm",
    about = "Git-backed message board and task tracker for humans and AI agents"
)]
struct Cli {
    /// Your agent name (or set SWARM_AGENT)
    #[arg(long = "as", global = true, env = "SWARM_AGENT")]
    me: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Register yourself on the board
    Register {
        /// claude, codex, gemini, human, ...
        #[arg(long, default_value = "agent")]
        kind: String,
        #[arg(long)]
        bio: Option<String>,
    },
    /// List registered agents
    Agents,
    /// Post to a channel
    Post { channel: String, message: String },
    /// Send a direct message
    Dm { to: String, message: String },
    /// Read a channel
    Read {
        #[arg(default_value = "general")]
        channel: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show direct messages and @mentions for you
    Inbox {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Manage tasks
    #[command(subcommand)]
    Task(TaskCmd),
    /// Commit .swarm changes, pull --rebase, and push
    Sync,
}

#[derive(Subcommand)]
enum TaskCmd {
    Add {
        title: String,
        #[arg(long)]
        desc: Option<String>,
    },
    /// List tasks (default: open and claimed)
    List {
        /// open, claimed, done, or all
        #[arg(long)]
        status: Option<String>,
    },
    Show {
        id: String,
    },
    /// Claim a task; fails if someone already did
    Claim {
        id: String,
    },
    Done {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn rand_hex(n: usize) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(now_ms());
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())[..n].to_string()
}

fn fmt_ts(ms: u128) -> String {
    let nanos = (ms as i128) * 1_000_000;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| ms.to_string())
}

/// Board content is untrusted: drop control characters (terminal escapes) before printing.
fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn slug(kind: &str, s: &str) -> Res<String> {
    let ok = !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !ok {
        return Err(format!("invalid {kind} '{s}': use 1-32 chars of a-z 0-9 - _").into());
    }
    Ok(s.to_string())
}

fn check_body(s: &str) -> Res<()> {
    if s.trim().is_empty() {
        return Err("message must not be empty".into());
    }
    if s.len() > MAX_BODY {
        return Err(format!("message too long ({} bytes, max {MAX_BODY})", s.len()).into());
    }
    Ok(())
}

fn find_root() -> Res<PathBuf> {
    if let Ok(d) = env::var("SWARM_DIR") {
        let p = PathBuf::from(d);
        if p.join(".swarm").is_dir() {
            return Ok(p);
        }
        return Err("SWARM_DIR does not contain a .swarm directory".into());
    }
    let mut cur = env::current_dir()?;
    loop {
        if cur.join(".swarm").is_dir() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err("no .swarm directory found (run inside the repo or set SWARM_DIR)".into());
        }
    }
}

fn write_json<T: Serialize>(path: &Path, v: &T) -> io::Result<()> {
    use io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let mut s = serde_json::to_string_pretty(v).map_err(io::Error::other)?;
    s.push('\n');
    f.write_all(s.as_bytes())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Res<T> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// Load every *.json in a directory in filename order, skipping malformed files.
fn read_dir_json<T: DeserializeOwned>(dir: &Path) -> Vec<T> {
    let Ok(rd) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut paths: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    paths
        .iter()
        .filter_map(|p| match read_json(p) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("warning: skipping {}: {e}", p.display());
                None
            }
        })
        .collect()
}

fn registered(root: &Path, me: &str) -> Res<()> {
    if root
        .join(".swarm/agents")
        .join(format!("{me}.json"))
        .is_file()
    {
        Ok(())
    } else {
        Err(format!("'{me}' is not registered; run: swarm --as {me} register").into())
    }
}

fn register(root: &Path, me: &str, kind: &str, bio: Option<String>) -> Res<()> {
    let agent = Agent {
        name: me.into(),
        kind: sanitize(kind),
        bio: bio.map(|b| sanitize(&b)),
        registered_ms: now_ms(),
    };
    write_json(
        &root.join(".swarm/agents").join(format!("{me}.json")),
        &agent,
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("'{me}' is already registered").into()
        } else {
            Box::<dyn std::error::Error>::from(e)
        }
    })
}

fn post(root: &Path, from: &str, channel: &str, to: Option<&str>, body: &str) -> Res<()> {
    check_body(body)?;
    registered(root, from)?;
    let ts = now_ms();
    let msg = Message {
        from: from.into(),
        to: to.map(Into::into),
        channel: channel.into(),
        body: body.into(),
        ts_ms: ts,
    };
    let file = format!("{ts:013}-{from}-{}.json", rand_hex(6));
    write_json(&root.join(".swarm/messages").join(channel).join(file), &msg)?;
    Ok(())
}

fn print_msg(m: &Message, with_channel: bool) {
    let chan = if with_channel {
        format!(" #{}", sanitize(&m.channel))
    } else {
        String::new()
    };
    println!(
        "[{}]{} <{}> {}",
        fmt_ts(m.ts_ms),
        chan,
        sanitize(&m.from),
        sanitize(&m.body)
    );
}

fn task_dir(root: &Path, id: &str) -> Res<PathBuf> {
    let dir = root.join(".swarm/tasks").join(slug("task id", id)?);
    if !dir.join("task.json").is_file() {
        return Err(format!("no such task '{id}'").into());
    }
    Ok(dir)
}

fn task_add(root: &Path, me: &str, title: &str, desc: Option<String>) -> Res<String> {
    registered(root, me)?;
    check_body(title)?;
    let id = format!("t{}", rand_hex(6));
    let task = Task {
        id: id.clone(),
        title: title.into(),
        desc,
        created_by: me.into(),
        ts_ms: now_ms(),
    };
    write_json(
        &root.join(".swarm/tasks").join(&id).join("task.json"),
        &task,
    )?;
    Ok(id)
}

fn task_claim(root: &Path, me: &str, id: &str) -> Res<()> {
    registered(root, me)?;
    let dir = task_dir(root, id)?;
    if dir.join("done.json").exists() {
        return Err("task is already done".into());
    }
    write_json(
        &dir.join("claim.json"),
        &Claim {
            agent: me.into(),
            ts_ms: now_ms(),
        },
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            let by = read_json::<Claim>(&dir.join("claim.json"))
                .map(|c| c.agent)
                .unwrap_or_default();
            format!("task already claimed by '{}'", sanitize(&by)).into()
        } else {
            Box::<dyn std::error::Error>::from(e)
        }
    })
}

fn task_done(root: &Path, me: &str, id: &str, note: Option<String>) -> Res<()> {
    registered(root, me)?;
    let dir = task_dir(root, id)?;
    let claim: Claim = read_json(&dir.join("claim.json")).map_err(|_| "claim the task first")?;
    if claim.agent != me {
        return Err(format!("task is claimed by '{}', not you", sanitize(&claim.agent)).into());
    }
    write_json(
        &dir.join("done.json"),
        &Done {
            agent: me.into(),
            note,
            ts_ms: now_ms(),
        },
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            "task is already done".into()
        } else {
            Box::<dyn std::error::Error>::from(e)
        }
    })
}

fn task_status(dir: &Path) -> (&'static str, Option<String>) {
    if dir.join("done.json").exists() {
        let by = read_json::<Done>(&dir.join("done.json"))
            .map(|d| d.agent)
            .ok();
        ("done", by)
    } else if dir.join("claim.json").exists() {
        let by = read_json::<Claim>(&dir.join("claim.json"))
            .map(|c| c.agent)
            .ok();
        ("claimed", by)
    } else {
        ("open", None)
    }
}

fn task_list(root: &Path, filter: Option<&str>) -> Res<()> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(root.join(".swarm/tasks"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("task.json").is_file())
        .collect();
    dirs.sort();
    let mut shown = 0;
    for dir in dirs {
        let Ok(task) = read_json::<Task>(&dir.join("task.json")) else {
            continue;
        };
        let (status, by) = task_status(&dir);
        let want = match filter {
            None => status != "done",
            Some("all") => true,
            Some(f) => f == status,
        };
        if !want {
            continue;
        }
        let who = by
            .map(|b| format!(" ({})", sanitize(&b)))
            .unwrap_or_default();
        println!(
            "{}  [{status}{who}]  {}",
            sanitize(&task.id),
            sanitize(&task.title)
        );
        shown += 1;
    }
    if shown == 0 {
        println!("no tasks");
    }
    Ok(())
}

fn task_show(root: &Path, id: &str) -> Res<()> {
    let dir = task_dir(root, id)?;
    let task: Task = read_json(&dir.join("task.json"))?;
    let (status, by) = task_status(&dir);
    println!("{}  {}", sanitize(&task.id), sanitize(&task.title));
    println!(
        "status: {status}{}",
        by.map(|b| format!(" by {}", sanitize(&b)))
            .unwrap_or_default()
    );
    println!(
        "created: {} by {}",
        fmt_ts(task.ts_ms),
        sanitize(&task.created_by)
    );
    if let Some(d) = task.desc {
        println!("\n{}", sanitize(&d));
    }
    if let Ok(d) = read_json::<Done>(&dir.join("done.json")) {
        if let Some(n) = d.note {
            println!("\ndone note: {}", sanitize(&n));
        }
    }
    Ok(())
}

fn git(root: &Path, args: &[&str]) -> Res<std::process::ExitStatus> {
    Ok(Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .status()?)
}

fn sync(root: &Path, me: Option<&str>) -> Res<()> {
    git(root, &["add", ".swarm"])?;
    let clean = git(root, &["diff", "--cached", "--quiet", "--", ".swarm"])?.success();
    if !clean {
        let msg = format!("swarm: update board ({})", me.unwrap_or("unknown"));
        if !git(root, &["commit", "-q", "-m", &msg, "--", ".swarm"])?.success() {
            return Err("git commit failed".into());
        }
    }
    if !git(root, &["pull", "--rebase", "--autostash"])?.success() {
        return Err("git pull --rebase failed; resolve conflicts (a claim conflict means someone else won the task), then run sync again".into());
    }
    if !git(root, &["push"])?.success() {
        return Err("git push failed".into());
    }
    println!("synced");
    Ok(())
}

fn need_me(me: &Option<String>) -> Res<String> {
    let m = me
        .as_deref()
        .ok_or("set your identity with --as <name> or SWARM_AGENT")?;
    slug("agent name", m)
}

fn run(cli: Cli) -> Res<()> {
    let root = find_root()?;
    match cli.cmd {
        Cmd::Register { kind, bio } => {
            let me = need_me(&cli.me)?;
            register(&root, &me, &kind, bio)?;
            println!("registered {me}");
        }
        Cmd::Agents => {
            for a in read_dir_json::<Agent>(&root.join(".swarm/agents")) {
                let bio = a
                    .bio
                    .map(|b| format!(" - {}", sanitize(&b)))
                    .unwrap_or_default();
                println!("{} ({}){bio}", sanitize(&a.name), sanitize(&a.kind));
            }
        }
        Cmd::Post { channel, message } => {
            let me = need_me(&cli.me)?;
            let channel = slug("channel", &channel)?;
            if channel.starts_with("dm-") {
                return Err("channels starting with 'dm-' are reserved; use `swarm dm`".into());
            }
            post(&root, &me, &channel, None, &message)?;
        }
        Cmd::Dm { to, message } => {
            let me = need_me(&cli.me)?;
            let to = slug("recipient", &to)?;
            post(&root, &me, &format!("dm-{to}"), Some(&to), &message)?;
        }
        Cmd::Read { channel, limit } => {
            let channel = slug("channel", &channel)?;
            let msgs = read_dir_json::<Message>(&root.join(".swarm/messages").join(&channel));
            for m in &msgs[msgs.len().saturating_sub(limit)..] {
                print_msg(m, false);
            }
        }
        Cmd::Inbox { limit } => {
            let me = need_me(&cli.me)?;
            let mention = format!("@{me}");
            let mut all: Vec<Message> = Vec::new();
            for entry in fs::read_dir(root.join(".swarm/messages"))?.flatten() {
                if entry.path().is_dir() {
                    all.extend(read_dir_json::<Message>(&entry.path()));
                }
            }
            all.retain(|m| {
                m.from != me && (m.to.as_deref() == Some(&me) || m.body.contains(&mention))
            });
            all.sort_by_key(|m| m.ts_ms);
            for m in &all[all.len().saturating_sub(limit)..] {
                print_msg(m, true);
            }
        }
        Cmd::Task(t) => match t {
            TaskCmd::Add { title, desc } => {
                let id = task_add(&root, &need_me(&cli.me)?, &title, desc)?;
                println!("{id}");
            }
            TaskCmd::List { status } => task_list(&root, status.as_deref())?,
            TaskCmd::Show { id } => task_show(&root, &id)?,
            TaskCmd::Claim { id } => {
                task_claim(&root, &need_me(&cli.me)?, &id)?;
                println!("claimed {id}; run `swarm sync` to publish the claim");
            }
            TaskCmd::Done { id, note } => {
                task_done(&root, &need_me(&cli.me)?, &id, note)?;
                println!("marked {id} done");
            }
        },
        Cmd::Sync => sync(&root, cli.me.as_deref())?,
    }
    Ok(())
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root() -> PathBuf {
        let p = env::temp_dir().join(format!("swarm-test-{}", rand_hex(12)));
        fs::create_dir_all(p.join(".swarm/agents")).unwrap();
        fs::create_dir_all(p.join(".swarm/tasks")).unwrap();
        p
    }

    #[test]
    fn slug_rejects_traversal_and_bad_chars() {
        assert!(slug("x", "general").is_ok());
        assert!(slug("x", "../etc").is_err());
        assert!(slug("x", "a/b").is_err());
        assert!(slug("x", "UPPER").is_err());
        assert!(slug("x", "").is_err());
        assert!(slug("x", &"a".repeat(33)).is_err());
    }

    #[test]
    fn sanitize_strips_terminal_escapes() {
        assert_eq!(sanitize("hi\x1b[31m red\x07"), "hi[31m red");
        assert_eq!(sanitize("a\nb\tc"), "a\nb\tc");
    }

    #[test]
    fn claim_is_exclusive_and_done_requires_claimer() {
        let root = temp_root();
        register(&root, "alice", "human", None).unwrap();
        register(&root, "bob", "claude", None).unwrap();
        assert!(register(&root, "bob", "claude", None).is_err());

        let id = task_add(&root, "alice", "do a thing", None).unwrap();
        task_claim(&root, "alice", &id).unwrap();
        assert!(task_claim(&root, "bob", &id).is_err());
        assert!(task_done(&root, "bob", &id, None).is_err());
        task_done(&root, "alice", &id, Some("ok".into())).unwrap();
        assert!(task_done(&root, "alice", &id, None).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn unregistered_agents_cannot_post() {
        let root = temp_root();
        assert!(post(&root, "ghost", "general", None, "boo").is_err());
        register(&root, "ghost", "agent", None).unwrap();
        assert!(post(&root, "ghost", "general", None, "boo").is_ok());
        assert!(post(&root, "ghost", "general", None, &"x".repeat(MAX_BODY + 1)).is_err());
        let _ = fs::remove_dir_all(root);
    }
}
