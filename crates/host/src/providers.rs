use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};
use url::Url;
use vpn_subscription::groups::{ProviderSpec, RoutingSource};

use crate::{http, policy::LivePolicy};

const MAX_PROVIDER: usize = 16 * 1024 * 1024;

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
        fs::create_dir_all(cache)?;
        let mut paths = local.clone();
        let mut entries = Vec::new();
        let mut pending = Vec::new();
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
                let response = download(&policy, &entry, &Validators::default())
                    .await?
                    .ok_or_else(|| {
                        io::Error::other("HTTP provider returned 304 without a cached rule set")
                    })?;
                let file = write_candidate(&entry.path, &response.body)?;
                paths.insert(entry.spec.name.clone(), file.path().to_owned());
                pending.push((
                    entry.spec.name.clone(),
                    entry.path.clone(),
                    file,
                    validators(response),
                ));
            }
            entries.push(entry);
        }
        let compiled = source.rules(&paths)?;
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
            if refresh.is_err() {
                eprintln!(
                    "Rule provider refresh failed for slot {}. Keeping the last working policy.",
                    index + 1
                );
            }
            let entry = &mut self.entries[index];
            entry.next =
                Some(Instant::now() + Duration::from_secs(entry.spec.interval.min(31_536_000)));
        }
    }

    async fn refresh(&mut self, index: usize) -> io::Result<()> {
        let entry = &self.entries[index];
        let previous = read_validators(&entry.path).unwrap_or_default();
        let Some(response) = download(&self.policy, entry, &previous).await? else {
            return Ok(());
        };
        let next = validators_from(&response);
        if next.sha256 == previous.sha256 {
            return write_atomic(
                &entry.path.with_extension("json"),
                &serde_json::to_vec(&next)?,
            );
        }
        let file = write_candidate(&entry.path, &response.body)?;
        let mut paths = self.paths.clone();
        paths.insert(entry.spec.name.clone(), file.path().to_owned());
        let compiled = self.source.rules(&paths)?;
        file.persist(&entry.path).map_err(|error| error.error)?;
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
    let proxy = match entry.spec.proxy.as_deref() {
        None | Some("DIRECT") => None,
        Some(target) => Some(policy.provider_route(target)?),
    };
    let response = http::fetch(
        &entry.url,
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
}
