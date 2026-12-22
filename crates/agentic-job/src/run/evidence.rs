//! Opt-in resource snapshots (`[session] upload-evidence`). Keep them
//! private until the session has ended and its results passed the staging gate.
//!
//! Every `EVERY`, and at each budget notice, a snapshot holds its number,
//! minute and trigger and the resource samples so far
//! (`session::sampler`). Its eventual artifact name is `PREFIX` `agent-evidence-N`.
//!
//! `run` stages the ZIPs and prints a receipt. A separate `upload-evidence`
//! invocation checks each ZIP against that receipt; the action invokes it only
//! after uploading the primary results. A service failure skips only its snapshot;
//! the HTTP timeout bounds the whole batch.
//!
//! Only counts and times: no text of the agent's, its logs or its
//! session. Text remains subject to the usual redaction and visibility checks.
//!
//! The service's token is not passed to the agent: no `ACTIONS_*`
//! variable reaches it (`session::process`). The agent is `run`'s user,
//! though, and like any step of the job can come by the token in other
//! ways (docs/workflow.md, "Which tokens reach what"): this adds no
//! write the agent did not already have.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use serde_json::{Value, json};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::session::Samples;

/// What the runner gives the JavaScript action that invokes `upload-evidence`.
pub const RUNTIME_TOKEN_VAR: &str = "ACTIONS_RUNTIME_TOKEN";
pub const RESULTS_URL_VAR: &str = "ACTIONS_RESULTS_URL";
/// The run's artifact prefix (`run.json`'s `artifact_prefix`), put
/// before each snapshot's name.
pub const PREFIX_VAR: &str = "AGENTIC_JOB_ARTIFACT_PREFIX";
const NAME: &str = "agent-evidence-";
const EVERY: Duration = Duration::from_secs(5 * 60);
/// About every five minutes of the longest job, 360 minutes, with its
/// notices: GitHub keeps at most 500 artifacts a job.
const MAX_SNAPSHOTS: u32 = 80;
/// As long as the transcript is kept (`run/action.yml`), or the
/// repository's limit (`RETENTION_VAR`) where that is shorter.
const RETENTION_DAYS: i64 = 30;
const RETENTION_VAR: &str = "GITHUB_RETENTION_DAYS";
const MAX_ANSWER_BYTES: u64 = 64 << 10;
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const SERVICE: &str = "twirp/github.actions.results.api.v1.ArtifactService/";
/// The scope of the runtime token that names the run and the job to the
/// results service: `Actions.Results:RUN:JOB`.
const RESULTS_SCOPE: &str = "Actions.Results:";
const ARTIFACT_VERSION: u32 = 4;
const USER_AGENT: &str = "agentic-job";
const SNAPSHOT_FILE: &str = "snapshot.json";

/// The runner's artifact service, as the runtime token reaches it.
#[derive(Clone)]
pub struct Service {
    url: String,
    token: String,
    run: String,
    job: String,
    http: ureq::Agent,
    /// How long each artifact is kept.
    retention_days: i64,
}

impl Service {
    /// The service of this job, from `RUNTIME_TOKEN_VAR` and
    /// `RESULTS_URL_VAR`, through the egress proxy where there is one.
    pub fn from_env() -> Result<Self> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .with_context(|| {
                    format!(
                        "{name} is not set: run/action.yml passes it where [session] upload-evidence is set"
                    )
                })
        };
        let mut service = Self::new(&var(RESULTS_URL_VAR)?, var(RUNTIME_TOKEN_VAR)?, http())?;
        let limit = std::env::var(RETENTION_VAR)
            .ok()
            .and_then(|d| d.parse().ok());
        if let Some(limit) = limit.filter(|&days: &i64| days > 0) {
            service.retention_days = service.retention_days.min(limit);
        }
        Ok(service)
    }

    fn new(url: &str, token: String, http: ureq::Agent) -> Result<Self> {
        let (run, job) = backend_ids(&token)?;
        Ok(Self {
            url: url.trim_end_matches('/').to_owned(),
            token,
            run,
            job,
            http,
            retention_days: RETENTION_DAYS,
        })
    }

    /// Uploads ZIP as the artifact NAME and returns its ID: created,
    /// put where the service says, and finalized with its size and hash.
    pub fn upload(&self, name: &str, zip: &[u8]) -> Result<String> {
        let expires = chrono::Utc::now() + chrono::Duration::days(self.retention_days);
        let request = json!({
            "workflow_run_backend_id": self.run,
            "workflow_job_run_backend_id": self.job,
            "name": name,
            "version": ARTIFACT_VERSION,
            "expires_at": expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        });
        let created = self.call("CreateArtifact", &request)?;
        let to = created["signed_upload_url"]
            .as_str()
            .context("the artifact service gave no upload URL")?;
        // The URL is signed: it is never logged, and needs no token.
        self.http
            .put(to)
            .header("x-ms-blob-type", "BlockBlob")
            .header("Content-Type", "application/zip")
            .header("User-Agent", USER_AGENT)
            .send(zip)
            .map_err(|err| failed("the artifact store", &err))?;
        let hex = sha256(zip);
        // Protobuf's JSON: an int64 is a string.
        let request = json!({
            "workflow_run_backend_id": self.run,
            "workflow_job_run_backend_id": self.job,
            "name": name,
            "size": zip.len().to_string(),
            "hash": format!("sha256:{hex}"),
        });
        let finalized = self.call("FinalizeArtifact", &request)?;
        match &finalized["artifact_id"] {
            Value::String(id) => Ok(id.clone()),
            Value::Number(id) => Ok(id.to_string()),
            _ => bail!("the artifact service gave no artifact ID"),
        }
    }

    /// Calls the service's METHOD with REQUEST; its answer must say `ok`.
    fn call(&self, method: &str, request: &Value) -> Result<Value> {
        let mut response = self
            .http
            .post(format!("{}/{SERVICE}{method}", self.url))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .header("User-Agent", USER_AGENT)
            .send(request.to_string())
            .map_err(|err| failed(&format!("the artifact service's {method}"), &err))?;
        let answer = response
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER_BYTES)
            .read_to_string()
            .map_err(|err| failed(&format!("the answer to {method}"), &err))?;
        let answer: Value = serde_json::from_str(&answer)
            .with_context(|| format!("the answer to {method} is not JSON"))?;
        ensure!(
            answer["ok"] == json!(true),
            "the artifact service refused {method}"
        );
        Ok(answer)
    }
}

/// The client of the services, through the egress proxy where there is one.
fn http() -> ureq::Agent {
    let tls =
        ureq::tls::TlsConfig::builder().root_certs(crate::sandbox::setup::agents::system_roots());
    ureq::Agent::config_builder()
        .tls_config(tls.build())
        .timeout_global(Some(HTTP_TIMEOUT))
        .max_redirects(0)
        .build()
        .into()
}

/// What failed, by the status only: the error of a transport may name
/// where it went.
fn failed(what: &str, err: &ureq::Error) -> anyhow::Error {
    match err {
        ureq::Error::StatusCode(status) => anyhow!("{what} answered {status}"),
        ureq::Error::Timeout(_) => anyhow!("{what} did not answer in time"),
        _ => anyhow!("{what} could not be reached"),
    }
}

/// The run and the job the runtime TOKEN is for, from its `scp` claim.
/// The token is not checked here: the service checks it.
fn backend_ids(token: &str) -> Result<(String, String)> {
    let payload = token
        .split('.')
        .nth(1)
        .context("the runtime token is not a JWT")?;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .context("the runtime token's claims are not base64")?;
    let claims: Value =
        serde_json::from_slice(&payload).context("the runtime token's claims are not JSON")?;
    let scopes = claims["scp"].as_str().unwrap_or_default();
    scopes
        .split(' ')
        .find_map(|scope| {
            let (run, job) = scope.strip_prefix(RESULTS_SCOPE)?.split_once(':')?;
            (!run.is_empty() && !job.is_empty()).then(|| (run.to_owned(), job.to_owned()))
        })
        .context("the runtime token names no run for the results service")
}

/// Why a snapshot was taken.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Trigger {
    Clock,
    Notice,
}

impl Trigger {
    fn as_str(self) -> &'static str {
        match self {
            Self::Clock => "clock",
            Self::Notice => "budget notice",
        }
    }
}

/// The uploads of a run.
pub struct Evidence {
    /// The session's resource samples; none for a run that samples none.
    pub samples: Option<Samples>,
}

/// The collection task has no path to the artifact service.
pub struct Running {
    task: JoinHandle<Vec<(u32, Vec<u8>)>>,
    stop: oneshot::Sender<()>,
}

impl Running {
    pub async fn stop(self) -> Option<Pending> {
        let _ = self.stop.send(());
        match self.task.await {
            Ok(snapshots) => Some(Pending { snapshots }),
            Err(_) => {
                eprintln!("warning: could not collect evidence");
                None
            }
        }
    }
}

pub struct Pending {
    snapshots: Vec<(u32, Vec<u8>)>,
}

impl Pending {
    pub(super) fn bundle(self, artifacts: &Path) -> Result<()> {
        for (n, zip) in self.snapshots {
            std::fs::write(artifacts.join(format!("{NAME}{n}.zip")), zip)?;
        }
        Ok(())
    }

    /// Only this receipt, not filenames discovered in the output tree, authorizes
    /// a later upload. It covers the exact ZIP bytes collected in memory.
    pub fn stage(self, out: &Path) -> Result<()> {
        let mut receipt = Vec::new();
        for (n, zip) in self.snapshots {
            let digest = sha256(&zip);
            let mut file = tempfile::NamedTempFile::new_in(out)?;
            file.write_all(&zip)?;
            file.persist_noclobber(out.join(&digest))?;
            receipt.push(format!("{n}:{}:{digest}", zip.len()));
        }
        if !receipt.is_empty() {
            writeln!(std::io::stdout().lock(), "{}", receipt.join(","))?;
        }
        Ok(())
    }
}

fn sha256(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Clone, Debug, clap::Args)]
pub struct Upload {
    #[arg(long)]
    out: PathBuf,
    /// Receipt printed by `run` after publication.
    #[arg(long)]
    receipt: String,
}

impl Upload {
    pub fn run(&self) {
        let batch = self.clone();
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(batch.upload());
        });
        match result.recv_timeout(HTTP_TIMEOUT) {
            Ok(Ok(())) => (),
            Ok(Err(code)) => eprintln!("warning: evidence refused ({code})"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                eprintln!("warning: evidence refused (batch_timeout)")
            }
            Err(_) => eprintln!("warning: evidence refused (worker_failed)"),
        }
    }

    fn upload(&self) -> Result<(), &'static str> {
        let service = Service::from_env().map_err(|_| "service_config")?;
        let prefix = prefix().map_err(|_| "service_config")?;
        for item in self.receipt.split(',') {
            let mut parts = item.split(':');
            let n = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|n| (1..=MAX_SNAPSHOTS).contains(n))
                .ok_or("receipt")?;
            let size = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|s| *s <= super::upload::MAX_FILE_BYTES)
                .ok_or("receipt")?;
            let digest = parts
                .next()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("receipt")?;
            if parts.next().is_some() {
                return Err("receipt");
            }
            let zip = crate::files::read_regular(&self.out.join(digest), size)
                .map_err(|_| "snapshot_read")?;
            if sha256(&zip) != digest {
                return Err("snapshot_mismatch");
            }
            if let Err(err) = service.upload(&format!("{prefix}{NAME}{n}"), &zip) {
                // Service errors' outer context names only fixed stages or HTTP status.
                eprintln!("warning: evidence #{n} refused: {err}");
            }
        }
        Ok(())
    }
}

/// The run's artifact prefix from `PREFIX_VAR`, as `run.json` says it.
pub fn prefix() -> Result<String> {
    let prefix = std::env::var(PREFIX_VAR).unwrap_or_default();
    ensure!(
        crate::external::is_artifact_prefix(&prefix),
        "{PREFIX_VAR} is not an artifact prefix"
    );
    Ok(prefix)
}

impl Evidence {
    /// Takes snapshots, each `EVERY` and at each NOTICE, until
    /// `MAX_SNAPSHOTS` or until stopped.
    pub fn start(self, notice: Arc<Notify>) -> Running {
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut schedule = Schedule::new();
            let mut snapshots = Vec::new();
            while let Some((n, trigger, minute)) = tokio::select! {
                sample = schedule.next(&notice) => sample,
                _ = &mut stopped => None,
            } {
                match Self::snapshot(self.samples.as_ref(), n, trigger, minute) {
                    Ok(zip) => snapshots.push((n, zip)),
                    Err(_) => eprintln!("warning: could not capture evidence #{n}"),
                }
            }
            snapshots
        });
        Running { task, stop }
    }
}

/// When snapshots are taken: `EVERY` after the start and at each notice,
/// at most `MAX_SNAPSHOTS` times.
struct Schedule {
    started: Instant,
    tick: tokio::time::Interval,
    taken: u32,
}

impl Schedule {
    fn new() -> Self {
        let started = Instant::now();
        let mut tick = tokio::time::interval_at(started + EVERY, EVERY);
        // A host too loaded to keep time delays the next snapshot rather
        // than bunching them up.
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            started,
            tick,
            taken: 0,
        }
    }

    /// Waits for the next snapshot: its number, why it is taken and the
    /// minute of the run; none after the last. A notice while a snapshot
    /// is taken is kept for the next.
    async fn next(&mut self, notice: &Notify) -> Option<(u32, Trigger, u64)> {
        if self.taken == MAX_SNAPSHOTS {
            return None;
        }
        let trigger = tokio::select! {
            _ = self.tick.tick() => Trigger::Clock,
            () = notice.notified() => Trigger::Notice,
        };
        self.taken += 1;
        Some((self.taken, trigger, self.started.elapsed().as_secs() / 60))
    }
}

impl Evidence {
    /// Snapshot N as a zip: `SNAPSHOT_FILE`, and the samples so far, which
    /// are numbers only.
    fn snapshot(
        samples: Option<&Samples>,
        n: u32,
        trigger: Trigger,
        minute: u64,
    ) -> Result<Vec<u8>> {
        let snapshot = json!({"n": n, "minute": minute, "trigger": trigger.as_str()});
        let mut files = vec![(SNAPSHOT_FILE, (snapshot.to_string() + "\n").into_bytes())];
        let resources = samples.and_then(Samples::jsonl);
        files.extend(resources.map(|jsonl| (crate::session::RESOURCES_FILE, jsonl)));
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, bytes) in files {
            zip.start_file(name, options)?;
            zip.write_all(&bytes)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use super::*;

    /// A runtime token's shape, built here so that no JWT is in the source.
    fn token(scopes: &str) -> String {
        let encode = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        let claims = json!({"scp": scopes}).to_string();
        format!("{}.{}.sig", encode("{}"), encode(&claims))
    }

    #[test]
    fn backend_ids_come_from_the_results_scope() {
        let cases = [
            (
                "Actions.GenericRead:00000000 Actions.Results:run-1:job-2",
                Some(("run-1", "job-2")),
            ),
            ("Actions.GenericRead:00000000", None),
            ("Actions.Results::job-2", None),
        ];
        for (scopes, want) in cases {
            let got = backend_ids(&token(scopes)).ok();
            let want = want.map(|(r, j)| (r.to_owned(), j.to_owned()));
            assert_eq!(got, want, "{scopes}");
        }
        assert!(backend_ids("not a token").is_err());
    }

    /// Snapshots come `EVERY` and at each notice, numbered, and stop at
    /// `MAX_SNAPSHOTS`.
    #[tokio::test(start_paused = true)]
    async fn snapshots_on_the_clock_and_at_notices() {
        let notice = Notify::new();
        let mut schedule = Schedule::new();
        let early = tokio::time::timeout(EVERY / 2, schedule.next(&notice)).await;
        assert!(early.is_err());
        notice.notify_one();
        assert_eq!(schedule.next(&notice).await, Some((1, Trigger::Notice, 2)));
        assert_eq!(schedule.next(&notice).await, Some((2, Trigger::Clock, 5)));
        let mut last = None;
        while let Some(taken) = schedule.next(&notice).await {
            last = Some(taken);
        }
        assert_eq!(last, Some((MAX_SNAPSHOTS, Trigger::Clock, 5 * 79)));
    }

    /// What the mock artifact service was given: the artifacts created,
    /// the blobs put, and the artifacts finalized, by name, with their
    /// size and hash.
    #[derive(Default)]
    struct Store {
        created: Vec<Value>,
        blobs: BTreeMap<String, Vec<u8>>,
        finalized: BTreeMap<String, Value>,
        bearer: Vec<String>,
    }

    /// A loopback artifact service that answers as GitHub's results
    /// service and blob store do, and serves the blobs back.
    fn serve() -> (String, Arc<Mutex<Store>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(Mutex::new(Store::default()));
        let (shared, base) = (store.clone(), root.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = BufReader::new(stream.unwrap());
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                let mut parts = line.split_whitespace();
                let (method, path) = (parts.next().unwrap().to_owned(), parts.next().unwrap());
                let path = path.to_owned();
                let mut length = 0;
                let mut bearer = None;
                loop {
                    let mut header = String::new();
                    stream.read_line(&mut header).unwrap();
                    let header = header.trim_end();
                    if header.is_empty() {
                        break;
                    }
                    let (name, value) = header.split_once(": ").unwrap();
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => length = value.parse().unwrap(),
                        "authorization" => bearer = Some(value.to_owned()),
                        _ => {}
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                let mut store = shared.lock().unwrap();
                store.bearer.extend(bearer);
                let answer = match (method.as_str(), path.as_str()) {
                    ("POST", p) if p.ends_with("/CreateArtifact") => {
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        let name = request["name"].as_str().unwrap().to_owned();
                        store.created.push(request);
                        json!({"ok": true, "signed_upload_url": format!("{base}/blob/{name}?sig=x")})
                            .to_string()
                            .into_bytes()
                    }
                    ("PUT", p) => {
                        let name = p.trim_start_matches("/blob/").split('?').next().unwrap();
                        store.blobs.insert(name.to_owned(), body);
                        Vec::new()
                    }
                    ("POST", p) if p.ends_with("/FinalizeArtifact") => {
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        let name = request["name"].as_str().unwrap().to_owned();
                        store.finalized.insert(name, request);
                        json!({"ok": true, "artifact_id": "7"})
                            .to_string()
                            .into_bytes()
                    }
                    ("GET", p) => store
                        .blobs
                        .get(p.trim_start_matches("/blob/"))
                        .cloned()
                        .unwrap_or_default(),
                    _ => panic!("unexpected {method} {path}"),
                };
                drop(store);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    answer.len()
                );
                let stream = stream.get_mut();
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(&answer).unwrap();
            }
        });
        (root, store)
    }

    fn http() -> ureq::Agent {
        ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into()
    }

    /// Collected evidence keeps its artifact format when released.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_snapshot_is_downloadable_after_release() {
        let (root, store) = serve();
        let runtime = token("Actions.Results:run-1:job-2");
        let service = Service::new(&format!("{root}/"), runtime.clone(), http()).unwrap();
        let zip = Evidence::snapshot(Some(&Samples::default()), 1, Trigger::Notice, 0).unwrap();
        service.upload("p-agent-evidence-1", &zip).unwrap();
        let finalized = store.lock().unwrap().finalized["p-agent-evidence-1"].clone();
        assert_eq!(finalized["workflow_run_backend_id"], "run-1");
        assert_eq!(finalized["workflow_job_run_backend_id"], "job-2");
        assert_eq!(
            store.lock().unwrap().bearer,
            [format!("Bearer {runtime}"), format!("Bearer {runtime}")],
            "the token goes to the service, not to the blob store"
        );

        let zip = http()
            .get(format!("{root}/blob/p-agent-evidence-1"))
            .call()
            .unwrap()
            .body_mut()
            .read_to_vec()
            .unwrap();
        let hash = ring::digest::digest(&ring::digest::SHA256, &zip);
        let hex: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(finalized["hash"], format!("sha256:{hex}"));
        assert_eq!(finalized["size"], zip.len().to_string());
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
        let mut read = |name: &str| {
            let mut text = String::new();
            archive
                .by_name(name)
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            text
        };
        let snapshot: Value = serde_json::from_str(&read(SNAPSHOT_FILE)).unwrap();
        assert_eq!(
            snapshot,
            json!({"n": 1, "minute": 0, "trigger": "budget notice"})
        );
        // No samples yet: nothing else, and no text of the agent's.
        let names: Vec<_> = archive.file_names().collect();
        assert_eq!(names, [SNAPSHOT_FILE]);
        let created = store.lock().unwrap().created.clone();
        assert_eq!(created[0]["version"], ARTIFACT_VERSION);
        assert!(created[0]["expires_at"].as_str().unwrap().ends_with('Z'));

        assert_eq!(store.lock().unwrap().created.len(), 1);
    }
}
