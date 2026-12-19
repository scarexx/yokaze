use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep_until},
};
use url::Url;
use vpn_subscription::groups::{ProviderSpec, RoutingSource};

use crate::{http, policy::LivePolicy};

const MAX_PROVIDER: usize = 16 * 1024 * 1024;
const MAX_PARALLEL_PROVIDER_FETCHES: usize = 6;
const COLD_START_PROVIDER_TIMEOUT: Duration = Duration::from_secs(3);
const COLD_START_DEFERRED_RETRY: Duration = Duration::from_secs(2);

struct Entry {
    spec: ProviderSpec,
    url: Url,
    path: PathBuf,
    next: Option<Instant>,
}

#[derive(Default, Deserialize, Serialize)]
struct Validators {
    sha256: String,
    etag: Option<String>,
    last_modified: Option<String>,
}

pub struct ProviderManager {
    source: RoutingSource,
    policy: Arc<LivePolicy>,
    paths: BTreeMap<String, PathBuf>,
    entries: Vec<Entry>,
    revision: u64,
}

impl ProviderManager {
    pub async fn prepare(
        source: RoutingSource,
        policy: Arc<LivePolicy>,
        local: &BTreeMap<String, PathBuf>,
        cache: &Path,
    ) -> io::Result<Self> {
        Self::prepare_with_timeout(source, policy, local, cache, COLD_START_PROVIDER_TIMEOUT).await
    }

    async fn prepare_with_timeout(
        source: RoutingSource,
        policy: Arc<LivePolicy>,
        local: &BTreeMap<String, PathBuf>,
        cache: &Path,
        cold_start_timeout: Duration,
    ) -> io::Result<Self> {
        fs::create_dir_all(cache)?;
        let mut paths = local.clone();
        let mut entries = Vec::new();
        let mut missing_indices = Vec::new();
        for spec in source.remote_providers()? {
            if local.contains_key(&spec.name) {
                continue;
            }
            let url = http::parse_url(&spec.url)?;
            // Namespace cache keys by provider URL and proxy so another profile cannot inherit a different rule set.
            let identity = serde_json::to_vec(&(&spec.name, &spec.url, &spec.proxy))?;
            let path = cache.join(format!(
                "{:x}.{}",
                Sha256::digest(identity),
                spec.format.extension()
            ));
            let entry = Entry {
                next: (spec.interval != 0).then(Instant::now),
                spec,
                url,
                path,
            };
            if entry.path.is_file() {
                paths.insert(entry.spec.name.clone(), entry.path.clone());
            } else {
                missing_indices.push(entries.len());
            }
            entries.push(entry);
        }
        let deadline = Instant::now() + cold_start_timeout;
        // If any uncached remote provider routes through an automatic (fallback/url-test) group
        // that has not been probed yet, run one parallel probe pass bounded by the cold-start budget.
        if missing_indices.iter().any(|&idx| {
            entries[idx]
                .spec
                .proxy
                .as_deref()
                .is_some_and(|target| policy.provider_route(target).is_err())
        }) && policy.has_automatic_groups()
        {
            let _ =
                tokio::time::timeout_at(deadline, policy.clone().prime_automatic_groups()).await;
        }
        let mut pending = Vec::new();
        let mut deferred_indices = Vec::new();
        if !missing_indices.is_empty() {
            let mut in_flight: BTreeSet<usize> = missing_indices.iter().copied().collect();
            let semaphore = Arc::new(Semaphore::new(MAX_PARALLEL_PROVIDER_FETCHES));
            let mut jobs = JoinSet::new();
            for &idx in &missing_indices {
                let entry_name = entries[idx].spec.name.clone();
                let entry_url = entries[idx].url.clone();
                let entry_proxy = entries[idx].spec.proxy.clone();
                let entry_path = entries[idx].path.clone();
                let policy = policy.clone();
                let semaphore = semaphore.clone();
                jobs.spawn(async move {
                    let _permit = semaphore
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("provider fetch cancelled"))?;
                    let downloaded = download_parts(
                        &policy,
                        &entry_url,
                        entry_proxy.as_deref(),
                        &Validators::default(),
                    )
                    .await
                    .and_then(|resp| {
                        resp.ok_or_else(|| {
                            io::Error::other("HTTP provider returned 304 without a cached rule set")
                        })
                    })
                    .and_then(|response| {
                        let file = write_candidate(&entry_path, &response.body)?;
                        Ok((entry_name, entry_path, file, validators(response)))
                    });
                    Ok::<_, io::Error>((idx, downloaded))
                });
            }
            loop {
                match tokio::time::timeout_at(deadline, jobs.join_next()).await {
                    Ok(Some(Ok(Ok((idx, Ok((name, destination, file, meta))))))) => {
                        in_flight.remove(&idx);
                        paths.insert(name.clone(), file.path().to_owned());
                        pending.push((name, destination, file, meta));
                    }
                    Ok(Some(Ok(Ok((idx, Err(_)))))) => {
                        in_flight.remove(&idx);
                        deferred_indices.push(idx);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => {
                        // Cold-start budget reached: abort slow/blocked fetches so connect proceeds
                        // immediately; background refresh will pull them right after tunnel bring-up.
                        jobs.abort_all();
                        break;
                    }
                }
            }
            deferred_indices.extend(in_flight);
        }
        if !deferred_indices.is_empty() {
            let retry_at = Instant::now() + COLD_START_DEFERRED_RETRY;
            for &idx in &deferred_indices {
                entries[idx].next = Some(retry_at);
            }
            crate::network::write_service_log(
                "policy_prepare",
                &format!(
                    "providers_deferred={} providers_loaded={}",
                    deferred_indices.len(),
                    pending.len()
                ),
            );
        }
        let compiled = source.rules_allowing_missing(&paths)?;
        for (name, destination, file, validators) in pending {
            file.persist(&destination).map_err(|error| error.error)?;
            let _ = write_atomic(
                &destination.with_extension("json"),
                &serde_json::to_vec(&validators)?,
            );
            paths.insert(name, destination);
        }
        policy.publish(compiled, 1);
        Ok(Self {
            source,
            policy,
            paths,
            entries,
            revision: 1,
        })
    }

    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        while let Some((index, next)) = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| Some((index, entry.next?)))
            .min_by_key(|&(_, time)| time)
        {
            tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => return,
                _ = sleep_until(next) => {},
            }
            let refresh = tokio::select! {
                biased;
                _ = stop.wait_for(|requested| *requested) => return,
                result = self.refresh(index) => result,
            };
            let missing_on_disk = !self.paths.contains_key(&self.entries[index].spec.name);
            if refresh.is_err() {
                eprintln!(
                    "Rule provider refresh failed for slot {}. Keeping the last working policy.",
                    index + 1
                );
            }
            let entry = &mut self.entries[index];
            let delay_secs = if refresh.is_err() && missing_on_disk {
                30
            } else if entry.spec.interval == 0 {
                if missing_on_disk { 30 } else { 0 }
            } else {
                entry.spec.interval.min(31_536_000)
            };
            entry.next = (delay_secs > 0).then(|| Instant::now() + Duration::from_secs(delay_secs));
        }
    }

    async fn refresh(&mut self, index: usize) -> io::Result<()> {
        let entry = &self.entries[index];
        let previous = read_validators(&entry.path).unwrap_or_default();
        let Some(response) = download(&self.policy, entry, &previous).await? else {
            return Ok(());
        };
        let next = validators_from(&response);
        if next.sha256 == previous.sha256 && self.paths.contains_key(&entry.spec.name) {
            return write_atomic(
                &entry.path.with_extension("json"),
                &serde_json::to_vec(&next)?,
            );
        }
        let file = write_candidate(&entry.path, &response.body)?;
        let mut paths = self.paths.clone();
        paths.insert(entry.spec.name.clone(), file.path().to_owned());
        let compiled = self.source.rules_allowing_missing(&paths)?;
        file.persist(&entry.path).map_err(|error| error.error)?;
        self.paths
            .insert(entry.spec.name.clone(), entry.path.clone());
        self.revision += 1;
        self.policy.publish(compiled, self.revision);
        let _ = write_atomic(
            &entry.path.with_extension("json"),
            &serde_json::to_vec(&next)?,
        );
        Ok(())
    }
}

async fn download(
    policy: &LivePolicy,
    entry: &Entry,
    validators: &Validators,
) -> io::Result<Option<http::Response>> {
    download_parts(policy, &entry.url, entry.spec.proxy.as_deref(), validators).await
}

async fn fetch_via_route(
    policy: &LivePolicy,
    url: &Url,
    proxy: Option<&vpn_vless::TcpRelay>,
    validators: &Validators,
) -> io::Result<Option<http::Response>> {
    let response = http::fetch(
        url,
        proxy,
        policy.protection.as_ref(),
        policy.bootstrap_resolver.as_deref(),
        validators.etag.as_deref(),
        validators.last_modified.as_deref(),
        MAX_PROVIDER,
    )
    .await?;
    if response.status == hyper::StatusCode::NOT_MODIFIED {
        return Ok(None);
    }
    if !response.status.is_success() {
        return Err(io::Error::other(
            "HTTP rule provider returned an error status",
        ));
    }
    Ok(Some(response))
}

async fn download_parts(
    policy: &LivePolicy,
    url: &Url,
    proxy_target: Option<&str>,
    validators: &Validators,
) -> io::Result<Option<http::Response>> {
    let primary_route = match proxy_target {
        None | Some("DIRECT") => Ok(None),
        Some(target) => policy.provider_route(target),
    };
    let primary_proxy = primary_route.as_ref().ok().copied().flatten();
    let mut last_err = match primary_route {
        Ok(proxy) => match fetch_via_route(policy, url, proxy, validators).await {
            Ok(resp) => return Ok(resp),
            Err(err) => err,
        },
        Err(err) => err,
    };
    // If direct ISP download fails (e.g. TSPU/CDN timeout) or the configured group
    // has no healthy member yet, automatically fall back through working subscription relays.
    if proxy_target != Some("DIRECT") {
        for relay in policy.fallback_proxy_relays() {
            if primary_proxy.is_some_and(|p| std::ptr::eq(p, relay)) {
                continue;
            }
            match fetch_via_route(policy, url, Some(relay), validators).await {
                Ok(resp) => return Ok(resp),
                Err(err) => last_err = err,
            }
        }
    }
    Err(last_err)
}

fn validators(response: http::Response) -> Validators {
    validators_from(&response)
}

fn validators_from(response: &http::Response) -> Validators {
    Validators {
        sha256: format!("{:x}", Sha256::digest(&response.body)),
        etag: response.etag.clone(),
        last_modified: response.last_modified.clone(),
    }
}

fn read_validators(path: &Path) -> io::Result<Validators> {
    let mut meta = Vec::new();
    File::open(path.with_extension("json"))?
        .take(4097)
        .read_to_end(&mut meta)?;
    let validators = serde_json::from_slice::<Validators>(&meta)?;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_PROVIDER as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PROVIDER || validators.sha256 != format!("{:x}", Sha256::digest(&bytes)) {
        return Err(io::Error::other("rule provider cache changed"));
    }
    Ok(validators)
}

fn write_candidate(path: &Path, bytes: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| io::Error::other("missing cache directory"))?,
    )?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Egress, FlowPolicy};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use vpn_subscription::rules::Network;

    // Mihomo 1.19.34 domain MRS generated from before.test and after.test.
    const BEFORE: &[u8] = &[
        40, 181, 47, 253, 4, 0, 53, 1, 0, 100, 1, 77, 82, 83, 1, 0, 8, 106, 170, 170, 0, 11, 116,
        115, 101, 116, 46, 101, 114, 111, 102, 101, 98, 5, 0, 96, 152, 157, 242, 104, 186, 193, 50,
        1, 174, 211, 2, 24, 170, 78, 200,
    ];
    const AFTER: &[u8] = &[
        40, 181, 47, 253, 4, 0, 45, 1, 0, 84, 1, 77, 82, 83, 1, 0, 4, 26, 170, 170, 0, 10, 116,
        115, 101, 116, 46, 114, 101, 116, 102, 97, 5, 0, 96, 152, 157, 242, 104, 186, 193, 50, 1,
        174, 211, 2, 169, 117, 97, 156,
    ];

    #[tokio::test]
    async fn refresh_replaces_live_providers_and_keeps_last_valid_snapshot_on_error() {
        check_refresh("mrs", "domain", BEFORE, AFTER).await;
        check_refresh(
            "yaml",
            "classical",
            b"payload: ['DOMAIN,before.test']\n",
            b"payload: ['DOMAIN,after.test']\n",
        )
        .await;
        check_refresh(
            "text",
            "classical",
            b"# fixture\nDOMAIN,before.test\n",
            b"\xef\xbb\xbfDOMAIN,after.test\n",
        )
        .await;
    }

    async fn check_refresh(
        format: &str,
        behavior: &str,
        before: &'static [u8],
        after: &'static [u8],
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/rules", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (tag, validator, body) in [
                ("one", None, before),
                ("two", Some("one"), after),
                ("bad", Some("two"), b"invalid"),
            ] {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(client.read_u8().await.unwrap());
                }
                if let Some(validator) = validator {
                    assert!(
                        String::from_utf8_lossy(&request)
                            .contains(&format!("if-none-match: \"{validator}\""))
                    );
                }
                client.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"{tag}\"\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
                client.write_all(body).await.unwrap();
            }
        });
        let source = RoutingSource::from_bytes(serde_json::to_string(&serde_json::json!({
            "rule-providers": {"volatile": {"type":"http","format":format,"behavior":behavior,"url":url}},
            "rules":["RULE-SET,volatile,REJECT","MATCH,DIRECT"]
        })).unwrap().as_bytes()).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        let folder = tempfile::tempdir().unwrap();
        let mut manager =
            ProviderManager::prepare(source, live.clone(), &BTreeMap::new(), folder.path())
                .await
                .unwrap();
        let policy = FlowPolicy::Live(live);
        let route = |domain| {
            policy.plan(
                "192.0.2.1:443".parse().unwrap(),
                Network::Tcp,
                Some(domain),
                None,
                None,
                None,
            )
        };
        assert!(matches!(
            route("before.test").egress,
            Egress::Reject("rejected_by_policy")
        ));
        let admitted = route("after.test");
        assert!(matches!(admitted.egress, Egress::Direct));
        assert_eq!(admitted.decision.revision, 1);
        manager.refresh(0).await.unwrap();
        assert!(matches!(route("before.test").egress, Egress::Direct));
        assert!(matches!(
            route("after.test").egress,
            Egress::Reject("rejected_by_policy")
        ));
        assert_eq!(route("after.test").decision.revision, 2);
        assert!(manager.refresh(0).await.is_err());
        assert_eq!(fs::read(&manager.entries[0].path).unwrap(), after);
        assert_eq!(route("after.test").decision.revision, 2);
        assert!(matches!(admitted.egress, Egress::Direct));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cold_start_defers_unreachable_provider_and_recovers_on_refresh() {
        // Bind a listener, return HTTP 503 on first cold-start attempt, then 200 on refresh.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/rules", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (status, body) in [
                ("503 Service Unavailable", b"".as_slice()),
                ("200 OK", b"payload: ['DOMAIN,recovered.test']\n".as_slice()),
            ] {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    req.push(client.read_u8().await.unwrap());
                }
                client
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                if !body.is_empty() {
                    client.write_all(body).await.unwrap();
                }
            }
        });
        let source = RoutingSource::from_bytes(
            serde_json::to_string(&serde_json::json!({
                "rule-providers": {
                    "delayed": {"type":"http","format":"yaml","behavior":"classical","url":url}
                },
                "rules": ["RULE-SET,delayed,REJECT", "MATCH,DIRECT"]
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        let folder = tempfile::tempdir().unwrap();
        let mut manager =
            ProviderManager::prepare(source, live.clone(), &BTreeMap::new(), folder.path())
                .await
                .expect("cold start must not fail when a remote rule provider is temporarily down");
        assert!(manager.entries[0].next.is_some());
        let policy = FlowPolicy::Live(live);
        let plan = |domain| {
            policy.plan(
                "192.0.2.1:443".parse().unwrap(),
                Network::Tcp,
                Some(domain),
                None,
                None,
                None,
            )
        };
        assert!(matches!(plan("recovered.test").egress, Egress::Direct));

        // Once the remote provider comes back online, refresh compiles and activates it.
        manager.refresh(0).await.unwrap();
        assert!(matches!(
            plan("recovered.test").egress,
            Egress::Reject("rejected_by_policy")
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cold_start_times_out_hanging_provider_and_adopts_fast_provider_promptly() {
        // Hanging server accepts TCP and stalls forever without sending HTTP headers.
        let hanging_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hanging_url = format!("http://{}/hang", hanging_listener.local_addr().unwrap());
        let hanging_server = tokio::spawn(async move {
            let (_socket, _) = hanging_listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        // Fast server replies immediately with a valid rule set.
        let fast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_url = format!("http://{}/fast", fast_listener.local_addr().unwrap());
        let fast_server = tokio::spawn(async move {
            let (mut client, _) = fast_listener.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(client.read_u8().await.unwrap());
            }
            let body = b"payload: ['DOMAIN,fast.test']\n";
            client
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            client.write_all(body).await.unwrap();
        });

        let source = RoutingSource::from_bytes(
            serde_json::to_string(&serde_json::json!({
                "rule-providers": {
                    "hanging": {"type":"http","format":"yaml","behavior":"classical","url":hanging_url},
                    "fast": {"type":"http","format":"yaml","behavior":"classical","url":fast_url}
                },
                "rules": [
                    "RULE-SET,hanging,REJECT",
                    "RULE-SET,fast,REJECT",
                    "MATCH,DIRECT"
                ]
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        let folder = tempfile::tempdir().unwrap();

        let started = std::time::Instant::now();
        let manager = ProviderManager::prepare_with_timeout(
            source,
            live.clone(),
            &BTreeMap::new(),
            folder.path(),
            Duration::from_millis(150),
        )
        .await
        .expect("cold start must not stall or fail on a hanging provider");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "prepare_with_timeout stalled for {elapsed:?} instead of returning promptly"
        );

        // Fast provider was adopted immediately; hanging provider was deferred with short retry.
        assert!(manager.paths.contains_key("fast"));
        assert!(!manager.paths.contains_key("hanging"));
        let hanging_entry = manager
            .entries
            .iter()
            .find(|e| e.spec.name == "hanging")
            .unwrap();
        let retry_at = hanging_entry
            .next
            .expect("hanging provider must be scheduled for fast deferred retry");
        assert!(
            retry_at.saturating_duration_since(Instant::now())
                <= COLD_START_DEFERRED_RETRY + Duration::from_millis(200)
        );

        let policy = FlowPolicy::Live(live);
        let fast_plan = policy.plan(
            "192.0.2.1:443".parse().unwrap(),
            Network::Tcp,
            Some("fast.test"),
            None,
            None,
            None,
        );
        assert!(matches!(
            fast_plan.egress,
            Egress::Reject("rejected_by_policy")
        ));

        fast_server.await.unwrap();
        hanging_server.abort();
    }
}
