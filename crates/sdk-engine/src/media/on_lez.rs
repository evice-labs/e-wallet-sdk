//! Pictures stored on LEZ itself, in transactions (ChunkTech), as the Logos NFT mint programs do.
//!
//! Their links look like Logos Storage ones (`cid://…`), but a Logos Storage node doesn't have
//! the files, and the link is the picture itself, not a JSON document about it.

use super::*;
use crate::client::TestnetSequencerClient;
use lez_nft_sdk::{FileError, FileFetch, Network, PictureList, PictureSource, image_mime};
use std::future::Future;
use tokio::task::JoinSet;
use wallet::WalletSequencerClient;

const SOURCE_KIND: &str = "lez";
/// Transactions read at the same time.
const PARALLEL_READS: usize = 8;

/// The CID of a picture stored on LEZ, or `None` when the link is anything else.
pub fn lez_picture_cid(raw_uri: &str) -> Option<String> {
    match PictureSource::of(raw_uri) {
        PictureSource::OnChain(cid) => Some(cid),
        PictureSource::Other(_) => None,
    }
}

/// Shows a picture stored on LEZ. It is read from the sequencer the wallet already uses, so no
/// media host is contacted, and every byte is checked against the link.
pub async fn resolve_lez_picture(
    data_dir: &Path,
    client: &TestnetSequencerClient,
    raw_uri: &str,
    cid: &str,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> ResolvedNftMetadataView {
    let client = client.clone();
    let read = move |hash: [u8; 32]| {
        let client = client.clone();
        async move {
            let found = client
                .get_transaction(common::HashType(hash))
                .await
                .map_err(|e| MediaError::FetchFailed(format!("Reading from LEZ failed: {e}")))?;
            let (tx, _block) = found
                .ok_or_else(|| MediaError::FetchFailed("LEZ doesn't have this file".into()))?;
            borsh::to_vec(&tx).map_err(MediaError::Io)
        }
    };
    let cache = MediaCache::for_data_dir(data_dir);
    let outcome = picture(&cache, &Network::testnet(), cid, read).await;
    view(outcome, raw_uri, is_private_account, policy)
}

type Found = (PathBuf, CachedMediaSidecar, bool);

async fn picture<R, F>(
    cache: &MediaCache,
    net: &Network,
    cid: &str,
    read: R,
) -> Result<Found, MediaError>
where
    R: Fn([u8; 32]) -> F,
    F: Future<Output = Result<Vec<u8>, MediaError>> + Send + 'static,
{
    // Not the name Logos Storage files are cached under, so neither is taken for the other.
    let key = format!("lez:{cid}");
    if let Some((path, sidecar)) = cache.load_cached(&key, MediaKind::Asset) {
        return Ok((path, sidecar, true));
    }
    let limit = Duration::from_secs(MEDIA_FETCH_TIMEOUT_SECS);
    let bytes = tokio::time::timeout(limit, async {
        let bytes = file(net, cid, &read).await?;
        // One picture per copy: the first one stands for the collection.
        match PictureList::read(&bytes) {
            Some(list) => file(net, list.cover(), &read).await,
            None => Ok(bytes),
        }
    })
    .await
    .map_err(|_| MediaError::FetchFailed("Reading the picture from LEZ took too long".into()))??;

    let mime = image_mime(&bytes)
        .ok_or_else(|| MediaError::InvalidMetadata("the file on LEZ is not a picture".into()))?;
    let (path, sidecar) = cache.store(&key, MediaKind::Asset, &bytes, Some(mime), SOURCE_KIND)?;
    Ok((path, sidecar, false))
}

async fn file<R, F>(net: &Network, uri: &str, read: &R) -> Result<Vec<u8>, MediaError>
where
    R: Fn([u8; 32]) -> F,
    F: Future<Output = Result<Vec<u8>, MediaError>> + Send + 'static,
{
    let mut fetch = FileFetch::new(net, uri).map_err(file_error)?;
    loop {
        let mut needs = fetch.needs().into_iter();
        let mut reads = JoinSet::new();
        let start = |reads: &mut JoinSet<_>, hash| {
            let one = read(hash);
            reads.spawn(async move { (hash, one.await) });
        };
        for hash in needs.by_ref().take(PARALLEL_READS) {
            start(&mut reads, hash);
        }
        if reads.is_empty() {
            return fetch.finish().map_err(file_error);
        }
        while let Some(done) = reads.join_next().await {
            let (hash, transaction) =
                done.map_err(|e| MediaError::FetchFailed(format!("Reading from LEZ failed: {e}")))?;
            fetch.add(hash, &transaction?).map_err(file_error)?;
            if let Some(hash) = needs.next() {
                start(&mut reads, hash);
            }
        }
    }
}

fn file_error(e: FileError) -> MediaError {
    match e {
        FileError::NotOnChain => MediaError::InvalidUri(e.to_string()),
        _ => MediaError::FetchFailed(e.to_string()),
    }
}

/// The same answer as for any other NFT, without a metadata document: there is none.
fn view(
    outcome: Result<Found, MediaError>,
    raw_uri: &str,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> ResolvedNftMetadataView {
    let uri = raw_uri.trim().to_string();
    let (status, error, found) = match outcome {
        Ok(f) if f.2 => (STATUS_CACHED, None, Some(f)),
        Ok(f) => (STATUS_RESOLVED, None, Some(f)),
        Err(e) => (e.status_code(), Some(e.to_string()), None),
    };
    let sidecar = found.as_ref().map(|f| &f.1);
    ResolvedNftMetadataView {
        status: status.to_string(),
        is_private_account,
        source_kind: SOURCE_KIND.to_string(),
        from_cache: found.as_ref().is_some_and(|f| f.2),
        metadata_cached_path: None,
        parsed_metadata: None,
        image_uri: Some(uri.clone()),
        image_status: Some(status.to_string()),
        image_local_path: found.as_ref().map(|f| f.0.to_string_lossy().to_string()),
        image_mime_type: sidecar.map(|s| s.mime_type.clone()),
        image_size_bytes: sidecar.map(|s| s.size_bytes),
        image_cid: None,
        image_staging_path: None,
        cid: None,
        staging_path: None,
        use_mix_transport: false,
        advertise: false,
        error,
        disclosure: policy.disclosure.clone(),
        uri,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lez_chunk_core::{ENCODING_NONE, FORMAT_VERSION, Instruction, encode_cid, prepare};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

    /// The files a sequencer has, and how often it was asked.
    #[derive(Clone, Default)]
    struct Chain {
        transactions: HashMap<[u8; 32], Vec<u8>>,
        asked: Arc<AtomicUsize>,
    }

    impl Chain {
        /// A public LEZ transaction with no accounts, sent to the file program.
        fn send(&mut self, instruction: &Instruction) -> [u8; 32] {
            let message = borsh::to_vec(instruction).unwrap();
            let mut body = vec![0; 16 + 32];
            body.extend(Network::testnet().chunk_programs[0].value());
            body.extend((message.len() as u32).to_le_bytes());
            body.extend(message);
            let hash: [u8; 32] = Sha256::digest(&body).into();
            self.transactions.insert(hash, [&[0], &body[..]].concat());
            hash
        }

        fn store(&mut self, bytes: &[u8], piece_size: u32) -> String {
            let ready = prepare(bytes, piece_size, ENCODING_NONE).unwrap();
            let pieces = ready.bundle.pieces.iter().zip(0..);
            let hashes = pieces
                .map(|(data, index)| {
                    self.send(&Instruction::Piece {
                        root: ready.bundle.root,
                        index,
                        total: ready.bundle.total,
                        data: data.clone(),
                    })
                })
                .collect();
            let manifest = ready
                .manifest(FORMAT_VERSION, "a.png".into(), "image/png".into(), hashes)
                .unwrap();
            encode_cid(&self.send(&Instruction::Manifest(manifest)))
        }

        async fn show(&self, dir: &Path, cid: &str) -> Result<Found, MediaError> {
            let read = |hash| {
                self.asked.fetch_add(1, Ordering::SeqCst);
                let tx = self.transactions.get(&hash).cloned();
                async move { tx.ok_or_else(|| MediaError::FetchFailed("not there".into())) }
            };
            picture(
                &MediaCache::for_data_dir(dir),
                &Network::testnet(),
                cid,
                read,
            )
            .await
        }
    }

    fn png(size: usize) -> Vec<u8> {
        let body = (0..size).map(|i| (i % 251) as u8);
        PNG.iter().copied().chain(body).collect()
    }

    #[test]
    fn tells_lez_files_from_logos_storage_files() {
        let cid = encode_cid(&[7; 32]);
        assert_eq!(lez_picture_cid(&format!("cid://{cid}")), Some(cid));
        for other in [
            "",
            "https://example.com/a.json",
            "logos://zDvZRwzmAaBbCcDdEeFfGgHhJjKkLlMmNnPpQqRrSsTtUu",
            "cid:bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        ] {
            assert_eq!(lez_picture_cid(other), None, "{other}");
        }
    }

    #[tokio::test]
    async fn reads_a_picture_in_many_pieces_once() {
        let dir = tempfile::tempdir().unwrap();
        let (mut chain, bytes) = (Chain::default(), png(25_000));
        let cid = chain.store(&bytes, 1_000);

        let (path, sidecar, cached) = chain.show(dir.path(), &cid).await.unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!((sidecar.mime_type.as_str(), cached), ("image/png", false));
        assert_eq!(chain.asked.load(Ordering::SeqCst), 27);

        assert!(chain.show(dir.path(), &cid).await.unwrap().2);
        assert_eq!(
            chain.asked.load(Ordering::SeqCst),
            27,
            "the second time from the cache"
        );
    }

    #[tokio::test]
    async fn a_list_of_pictures_shows_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut chain = Chain::default();
        let (one, two) = (chain.store(&png(10), 100), chain.store(&png(20), 100));
        let list = format!("pioneers-art-list/v1\ncid://{one}\ncid://{two}\n");
        let cid = chain.store(list.as_bytes(), 1_000);
        let (path, ..) = chain.show(dir.path(), &cid).await.unwrap();
        assert_eq!(fs::read(path).unwrap(), png(10));
    }

    #[tokio::test]
    async fn refuses_what_is_missing_changed_or_no_picture() {
        let dir = tempfile::tempdir().unwrap();
        let mut chain = Chain::default();
        let html = chain.store(b"<html><script>", 100);
        let err = chain.show(dir.path(), &html).await.unwrap_err();
        assert_eq!(err.status_code(), STATUS_INVALID_METADATA);

        let cid = chain.store(&png(500), 100);
        let whole = chain.transactions.clone();
        for (hash, tx) in &whole {
            let mut changed = tx.clone();
            *changed.last_mut().unwrap() ^= 1;
            chain.transactions.insert(*hash, changed);
        }
        let err = chain.show(dir.path(), &cid).await.unwrap_err();
        assert_eq!(err.status_code(), STATUS_FETCH_FAILED);

        chain.transactions.clear();
        let err = chain.show(dir.path(), &cid).await.unwrap_err();
        assert_eq!(err.status_code(), STATUS_FETCH_FAILED);

        chain.transactions = whole;
        assert!(
            chain.show(dir.path(), &cid).await.is_ok(),
            "nothing bad was kept"
        );
    }

    #[test]
    fn the_answer_has_the_picture_and_no_document() {
        let sidecar = CachedMediaSidecar {
            uri: "lez:z1".into(),
            media_kind: MediaKind::Asset,
            mime_type: "image/png".into(),
            size_bytes: 9,
            file_name: "a.png".into(),
            source_kind: SOURCE_KIND.into(),
            cached_at_unix: 0,
        };
        let policy = MediaPrivacyPolicy::default();
        let v = view(
            Ok(("/x/a.png".into(), sidecar, false)),
            " cid://z1 ",
            true,
            &policy,
        );
        assert_eq!(
            (v.status.as_str(), v.uri.as_str()),
            ("resolved", "cid://z1")
        );
        assert_eq!(v.image_local_path.as_deref(), Some("/x/a.png"));
        assert_eq!(
            (v.image_status.as_deref(), v.parsed_metadata),
            (Some("resolved"), None)
        );
        // Nothing here may send the screens to the Logos Storage module.
        assert_eq!((v.cid, v.image_cid), (None, None));

        let v = view(
            Err(MediaError::FetchFailed("no".into())),
            "cid://z1",
            true,
            &policy,
        );
        assert_eq!(
            (v.status.as_str(), v.image_local_path),
            ("fetch_failed", None)
        );
    }
}
