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

const MAX_MRS: usize = 16 * 1024 * 1024;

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
            let path = cache.join(format!("{:x}.mrs", Sha256::digest(identity)));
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
                    "MRS refresh failed for provider slot {}. Keeping the last working policy.",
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
        validators.etag.as_deref(),
        validators.last_modified.as_deref(),
        MAX_MRS,
    )
    .await?;
    if response.status == hyper::StatusCode::NOT_MODIFIED {
        return Ok(None);
    }
    if !response.status.is_success() {
        return Err(io::Error::other(
            "HTTP MRS provider returned an error status",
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
        .take(MAX_MRS as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MRS || validators.sha256 != format!("{:x}", Sha256::digest(&bytes)) {
        return Err(io::Error::other("MRS cache changed"));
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
