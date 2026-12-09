use std::{
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use evertrace_domain::revision::RevisionId;
use rusqlite::{Connection as SqliteConnection, OpenFlags};

const READ_POOL_CAP: usize = 4;
const READ_BUSY_TIMEOUT: Duration = Duration::from_millis(2000);

pub struct ProcedureUsageRefs {
    pub references: Vec<RevisionId>,
    pub next: Option<RevisionId>,
}

/// The state root owns locks, CAS and spool; only this child is a normal native store.
pub fn native_root(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("store")
}

pub(crate) fn prepare_native_root(data_dir: &Path) -> Result<(), crate::StoreError> {
    use std::os::unix::fs::DirBuilderExt;
    let native = native_root(data_dir);
    let container_missing = match std::fs::symlink_metadata(&native) {
        Ok(_) => {
            evertrace_capture::ConfinedRoot::open_owned_private(&native)
                .map_err(|_| crate::StoreError::StoreCorrupt)?;
            let zvec = native.join(crate::vector_index::VECTOR_INDEX_DIR);
            match std::fs::symlink_metadata(&zvec) {
                Ok(_) => {
                    evertrace_capture::ConfinedRoot::open_owned_private(&zvec)
                        .map_err(|_| crate::StoreError::StoreCorrupt)?;
                    if !crate::JournalWriter::store_database_exists(data_dir)? {
                        return Err(crate::StoreError::StoreCorrupt);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(crate::StoreError::Io),
            }
            false
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => return Err(crate::StoreError::Io),
    };
    if container_missing {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&native)
            .map_err(|_| crate::StoreError::Io)?;
        std::fs::File::open(data_dir)
            .and_then(|file| file.sync_all())
            .map_err(|_| crate::StoreError::Io)?;
    }
    Ok(())
}

fn open_read_connection(
    data_dir: &Path,
    path: &Path,
) -> Result<SqliteConnection, crate::StoreError> {
    let native = native_root(data_dir);
    evertrace_capture::ConfinedRoot::open_owned_private(&native)
        .map_err(|_| crate::StoreError::StoreCorrupt)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| crate::StoreError::Io)?;
    validate_read_file(&metadata)?;
    let connection = SqliteConnection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| crate::StoreError::Io)?;
    connection
        .busy_timeout(READ_BUSY_TIMEOUT)
        .map_err(|_| crate::StoreError::Io)?;
    connection.set_prepared_statement_cache_capacity(64);
    connection
        .execute_batch(
            "PRAGMA query_only = ON; PRAGMA cache_size = -4096; PRAGMA mmap_size = 0; \
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|_| crate::StoreError::Io)?;
    crate::payload_codec::register_payload_functions(&connection)?;
    Ok(connection)
}

#[derive(Clone, Copy)]
pub(crate) struct ReadBinding {
    pub(crate) writer_bound: bool,
    pub(crate) incarnation: u64,
    pub(crate) file_identity: (u64, u64),
}

/// Cancellation for one blocking read. Dropping the outer read future marks
/// the token; the SQLite progress handler (and any explicit Rust check) aborts
/// the closure so the permit/fence/lease are released only after it really
/// exits.
pub struct ReadCancel(Arc<AtomicBool>);

impl ReadCancel {
    pub(crate) fn flag(&self) -> &AtomicBool {
        &self.0
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> Result<(), crate::StoreError> {
        if self.is_cancelled() {
            return Err(crate::StoreError::Io);
        }
        Ok(())
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn install_cancel(
    connection: &SqliteConnection,
    cancel: &Arc<AtomicBool>,
) -> Result<(), crate::StoreError> {
    let flag = Arc::clone(cancel);
    connection
        .progress_handler(1000, Some(move || flag.load(Ordering::SeqCst)))
        .map_err(|_| crate::StoreError::Io)
}

fn clear_cancel(connection: &SqliteConnection) {
    let _ = connection.progress_handler(0, None::<fn() -> bool>);
}

fn validate_read_file(metadata: &std::fs::Metadata) -> Result<(), crate::StoreError> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(crate::StoreError::InvalidType);
    }
    if metadata.uid() != current_uid()? {
        return Err(crate::StoreError::WrongOwner);
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(crate::StoreError::InvalidPermissions);
    }
    Ok(())
}

fn current_uid() -> Result<u32, crate::StoreError> {
    std::fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|_| crate::StoreError::Io)
}

/// Shared read side of one store. Owns a bounded WAL read-connection pool
/// (`cap = 4`), the maintenance fence readers drain through, and the published
/// writer binding. Pooled connections are drained on incarnation bump or
/// backup quiesce; queries pay zero writer-mutex locks and zero open/close.
#[derive(Clone)]
pub struct StoreReadHandle {
    inner: Arc<ReadHandleInner>,
}

pub(crate) type SharedVectorIndex =
    Arc<std::sync::RwLock<Option<crate::vector_index::ZvecVectorIndex>>>;

struct ReadHandleInner {
    data_dir: PathBuf,
    permits: Arc<tokio::sync::Semaphore>,
    fence: Arc<tokio::sync::RwLock<()>>,
    binding: Mutex<Option<ReadBinding>>,
    state: std::sync::RwLock<Option<Arc<std::sync::RwLock<crate::projections::StoreState>>>>,
    vector_index: std::sync::RwLock<Option<SharedVectorIndex>>,
    standalone_vector_index: std::sync::RwLock<Option<crate::vector_index::ZvecVectorIndex>>,
    pool: Mutex<Vec<SqliteConnection>>,
    hot_boot_cache: Mutex<Option<HotBootCache>>,
    incarnation: AtomicU64,
    commit_epoch: AtomicU64,
}

struct HotBootCache {
    incarnation: u64,
    commit_epoch: u64,
    frontier: u64,
    rows_by_id: std::collections::BTreeMap<String, crate::ObjectRow>,
}

fn is_hot_boot_row_id(row_id: &str) -> bool {
    !row_id.starts_with("object:evidence:source_observation:")
        && !row_id.starts_with("object:evidence:source_receipt:")
        && !row_id.starts_with("projection:evidence_surface:")
        && !row_id.starts_with("runtime:dirty:")
}

impl ReadHandleInner {
    fn drain_pool(&self) {
        if let Ok(mut pool) = self.pool.lock() {
            pool.clear();
        }
        if let Ok(mut cache) = self.hot_boot_cache.lock() {
            *cache = None;
        }
    }

    fn checkout_connection(&self, path: &Path) -> Result<SqliteConnection, crate::StoreError> {
        let pooled = self
            .pool
            .lock()
            .map_err(|_| crate::StoreError::StoreCorrupt)?
            .pop();
        match pooled {
            Some(connection) => Ok(connection),
            None => open_read_connection(&self.data_dir, path),
        }
    }

    fn return_connection(&self, connection: SqliteConnection, incarnation: u64, clean: bool) {
        clear_cancel(&connection);
        if !clean || !connection.is_autocommit() {
            return;
        }
        if self.incarnation.load(Ordering::SeqCst) != incarnation {
            return;
        }
        if let Ok(mut pool) = self.pool.lock()
            && pool.len() < READ_POOL_CAP
        {
            pool.push(connection);
        }
    }

    fn with_vector_index<T>(
        &self,
        identity: ReadBinding,
        read: impl FnOnce(&crate::vector_index::ZvecVectorIndex) -> Result<T, crate::StoreError>,
        empty: T,
    ) -> Result<T, crate::StoreError> {
        let zvec_path = native_root(&self.data_dir).join(crate::vector_index::VECTOR_INDEX_DIR);
        if identity.writer_bound {
            let shared = self
                .vector_index
                .read()
                .map_err(|_| crate::StoreError::StoreCorrupt)?
                .clone()
                .ok_or(crate::StoreError::Io)?;
            {
                let guard = shared.read().map_err(|_| crate::StoreError::StoreCorrupt)?;
                if let Some(index) = guard.as_ref() {
                    return read(index);
                }
            }
            // Lazy open only if the directory already exists on disk (0 PSS when absent).
            match std::fs::symlink_metadata(&zvec_path) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(empty),
                Err(_) => return Err(crate::StoreError::Io),
            }
            evertrace_capture::ConfinedRoot::open_owned_private(&zvec_path)
                .map_err(|_| crate::StoreError::StoreCorrupt)?;
            let mut guard = shared
                .write()
                .map_err(|_| crate::StoreError::StoreCorrupt)?;
            if guard.is_none() {
                *guard =
                    Some(crate::vector_index::ZvecVectorIndex::open_writable_existing(&zvec_path)?);
            }
            let Some(index) = guard.as_ref() else {
                return Ok(empty);
            };
            read(index)
        } else {
            {
                let guard = self
                    .standalone_vector_index
                    .read()
                    .map_err(|_| crate::StoreError::StoreCorrupt)?;
                if let Some(index) = guard.as_ref() {
                    return read(index);
                }
            }
            match std::fs::symlink_metadata(&zvec_path) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(empty),
                Err(_) => return Err(crate::StoreError::Io),
            }
            evertrace_capture::ConfinedRoot::open_owned_private(&zvec_path)
                .map_err(|_| crate::StoreError::StoreCorrupt)?;
            if crate::vector_index::has_pending_cleanup(&zvec_path) {
                return Ok(empty);
            }
            let mut guard = self
                .standalone_vector_index
                .write()
                .map_err(|_| crate::StoreError::StoreCorrupt)?;
            if guard.is_none() {
                *guard = Some(crate::vector_index::ZvecVectorIndex::open_read_only(
                    &zvec_path,
                )?);
            }
            let Some(index) = guard.as_ref() else {
                return Ok(empty);
            };
            read(index)
        }
    }

    fn search_vectors_sync(
        &self,
        identity: ReadBinding,
        expected_model: &str,
        vector: &[f32],
        filter: Option<&str>,
        topk: usize,
    ) -> Result<Vec<crate::vector_index::VectorSearchHit>, crate::StoreError> {
        self.with_vector_index(
            identity,
            |index| index.search(expected_model, vector, filter, topk),
            Vec::new(),
        )
    }

    fn existing_vector_hashes_sync(
        &self,
        identity: ReadBinding,
        row_ids: &[String],
    ) -> Result<std::collections::BTreeMap<String, String>, crate::StoreError> {
        let refs = row_ids.iter().map(String::as_str).collect::<Vec<_>>();
        self.with_vector_index(
            identity,
            |index| index.existing_hashes(&refs),
            std::collections::BTreeMap::new(),
        )
    }

    fn existing_vector_hashes_for_model_sync(
        &self,
        identity: ReadBinding,
        expected_model: &str,
        expected_dimension: u32,
        row_ids: &[String],
    ) -> Result<std::collections::BTreeMap<String, String>, crate::StoreError> {
        let refs = row_ids.iter().map(String::as_str).collect::<Vec<_>>();
        self.with_vector_index(
            identity,
            |index| index.existing_hashes_for_model(expected_model, expected_dimension, &refs),
            std::collections::BTreeMap::new(),
        )
    }
}

impl StoreReadHandle {
    /// An unbound publication target. Only a writer that completed its full
    /// validation, or the standalone read-only opener for this exact
    /// directory, may publish; reads while unbound fail closed.
    pub fn open(data_dir: &Path) -> Self {
        Self {
            inner: Arc::new(ReadHandleInner {
                data_dir: data_dir.to_owned(),
                permits: Arc::new(tokio::sync::Semaphore::new(READ_POOL_CAP)),
                fence: Arc::new(tokio::sync::RwLock::new(())),
                binding: Mutex::new(None),
                state: std::sync::RwLock::new(None),
                vector_index: std::sync::RwLock::new(None),
                standalone_vector_index: std::sync::RwLock::new(None),
                pool: Mutex::new(Vec::with_capacity(READ_POOL_CAP)),
                hot_boot_cache: Mutex::new(None),
                incarnation: AtomicU64::new(0),
                commit_epoch: AtomicU64::new(0),
            }),
        }
    }

    /// Bind a read-only handle to the real store on disk. Validates `ConfinedRoot`,
    /// permissions, and SQLite header/schema without scanning full journal history.
    pub async fn open_read_only(data_dir: &Path) -> Result<Self, crate::StoreError> {
        let handle = Self::open(data_dir);
        let path = sqlite_path(data_dir);
        let metadata = std::fs::symlink_metadata(&path).map_err(|_| crate::StoreError::Io)?;
        validate_read_file(&metadata)?;
        let connection = open_read_connection(data_dir, &path)?;
        crate::sqlite_state::validate_read_header(&connection)?;
        handle.bind(
            ReadBinding {
                writer_bound: false,
                incarnation: 0,
                file_identity: (metadata.dev(), metadata.ino()),
            },
            0,
        );
        handle.inner.return_connection(connection, 0, true);
        Ok(handle)
    }

    pub fn data_dir(&self) -> &Path {
        &self.inner.data_dir
    }

    /// The actual published physical incarnation, or 0 while unbound.
    pub fn incarnation(&self) -> u64 {
        self.inner.incarnation.load(Ordering::SeqCst)
    }

    pub(crate) fn publish_writer_binding(
        &self,
        sqlite: &crate::sqlite_state::SqliteHandle,
        state: Arc<std::sync::RwLock<crate::projections::StoreState>>,
        vector_index: SharedVectorIndex,
    ) -> Result<(), crate::StoreError> {
        let (incarnation, commit_epoch, file_identity) = {
            let mut sqlite_state = sqlite.lock().map_err(|_| crate::StoreError::StoreCorrupt)?;
            let stamp = sqlite_state.stamp()?;
            (
                stamp.incarnation,
                stamp.commit_epoch,
                sqlite_state.file_identity(),
            )
        };
        if let Ok(mut slot) = self.inner.state.write() {
            *slot = Some(state);
        }
        if let Ok(mut slot) = self.inner.vector_index.write() {
            *slot = Some(vector_index);
        }
        self.bind(
            ReadBinding {
                writer_bound: true,
                incarnation,
                file_identity,
            },
            commit_epoch,
        );
        Ok(())
    }

    pub(crate) fn note_commit_epoch(&self, commit_epoch: u64) {
        if let Ok(mut cache) = self.inner.hot_boot_cache.lock() {
            *cache = None;
        }
        self.inner
            .commit_epoch
            .store(commit_epoch, Ordering::SeqCst);
    }

    pub(crate) fn note_incremental_commit_epoch(
        &self,
        commit_epoch: u64,
        frontier: u64,
        objects: &[crate::ObjectRow],
        deleted_object_ids: &[String],
    ) {
        if let Ok(mut cache) = self.inner.hot_boot_cache.lock() {
            let incarnation = self.inner.incarnation.load(Ordering::SeqCst);
            if let Some(entry) = cache.as_mut()
                && entry.incarnation == incarnation
                && entry.frontier < frontier
            {
                for row_id in deleted_object_ids {
                    if is_hot_boot_row_id(row_id) {
                        entry.rows_by_id.remove(row_id);
                    }
                }
                for obj in objects {
                    if is_hot_boot_row_id(&obj.row_id) {
                        entry.rows_by_id.insert(obj.row_id.clone(), obj.clone());
                    }
                }
                entry.commit_epoch = commit_epoch;
                entry.frontier = frontier;
            } else {
                *cache = None;
            }
        }
        self.inner
            .commit_epoch
            .store(commit_epoch, Ordering::SeqCst);
    }

    pub(crate) async fn try_cached_project_current(
        &self,
    ) -> Result<Option<crate::projections::CurrentFacts>, crate::StoreError> {
        let _fence = Arc::clone(&self.inner.fence).read_owned().await;
        let identity = self.bound_identity()?;
        if !identity.writer_bound {
            return Ok(None);
        }
        let epoch_before = self.inner.commit_epoch.load(Ordering::SeqCst);
        let state_arc = self
            .inner
            .state
            .read()
            .map_err(|_| crate::StoreError::StoreCorrupt)?
            .clone();
        let Some(state_arc) = state_arc else {
            return Ok(None);
        };
        let guard = state_arc
            .read()
            .map_err(|_| crate::StoreError::StoreCorrupt)?;
        if !guard.has_no_scope_purges() || !guard.has_no_deleted_support_contracts() {
            return Ok(None);
        }
        let frontier = guard.committed_frontier();
        let cached_rows = {
            let cache = self
                .inner
                .hot_boot_cache
                .lock()
                .map_err(|_| crate::StoreError::StoreCorrupt)?;
            match cache.as_ref() {
                Some(entry)
                    if entry.incarnation == identity.incarnation
                        && entry.commit_epoch == epoch_before
                        && entry.frontier == frontier =>
                {
                    Some(entry.rows_by_id.values().cloned().collect::<Vec<_>>())
                }
                _ => None,
            }
        };
        let Some(rows) = cached_rows else {
            return Ok(None);
        };
        let epoch_after = self.inner.commit_epoch.load(Ordering::SeqCst);
        if epoch_before != epoch_after
            || self.inner.incarnation.load(Ordering::SeqCst) != identity.incarnation
        {
            return Ok(None);
        }
        crate::projections::CurrentFacts::from_state_and_other_rows(frontier, rows, &guard)
            .map(Some)
    }

    pub(crate) fn store_hot_boot_cache(
        &self,
        identity: ReadBinding,
        frontier: u64,
        rows: Vec<crate::ObjectRow>,
    ) {
        if !identity.writer_bound {
            return;
        }
        let epoch = self.inner.commit_epoch.load(Ordering::SeqCst);
        if self.inner.incarnation.load(Ordering::SeqCst) != identity.incarnation {
            return;
        }
        if let Ok(mut cache) = self.inner.hot_boot_cache.lock() {
            if cache.as_ref().is_some_and(|entry| {
                entry.incarnation == identity.incarnation && entry.frontier >= frontier
            }) {
                return;
            }
            let rows_by_id = rows
                .into_iter()
                .map(|row| (row.row_id.clone(), row))
                .collect();
            *cache = Some(HotBootCache {
                incarnation: identity.incarnation,
                commit_epoch: epoch,
                frontier,
                rows_by_id,
            });
        }
    }

    pub(crate) fn revoke(&self) {
        if let Ok(mut binding) = self.inner.binding.lock() {
            *binding = None;
        }
        if let Ok(mut slot) = self.inner.state.write() {
            *slot = None;
        }
        if let Ok(mut slot) = self.inner.vector_index.write() {
            *slot = None;
        }
        if let Ok(mut slot) = self.inner.standalone_vector_index.write()
            && let Some(index) = slot.take()
        {
            let _ = index.try_close();
        }
        self.inner.incarnation.store(0, Ordering::SeqCst);
        self.inner.drain_pool();
    }

    pub(crate) async fn read_live_state<T, F>(&self, read: F) -> Result<T, crate::StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&crate::projections::StoreState, ReadBinding) -> Result<T, crate::StoreError>
            + Send
            + 'static,
    {
        let _fence = Arc::clone(&self.inner.fence).read_owned().await;
        let identity = self.bound_identity()?;
        let state = self
            .inner
            .state
            .read()
            .map_err(|_| crate::StoreError::StoreCorrupt)?
            .clone()
            .ok_or(crate::StoreError::Io)?;
        let guard = state.read().map_err(|_| crate::StoreError::StoreCorrupt)?;
        read(&guard, identity)
    }

    pub(crate) async fn read_live_wal<T, F>(&self, read: F) -> Result<T, crate::StoreError>
    where
        T: Send + 'static,
        F: FnOnce(
                &crate::projections::StoreState,
                &SqliteConnection,
                &ReadCancel,
                ReadBinding,
            ) -> Result<T, crate::StoreError>
            + Send
            + 'static,
    {
        let inner = Arc::clone(&self.inner);
        let path = sqlite_path(&inner.data_dir);
        self.read_blocking_bound(move |cancel, identity| {
            let connection = inner.checkout_connection(&path)?;
            install_cancel(&connection, &cancel.0)?;
            let mut connection = Some(connection);
            let wait_deadline = std::time::Instant::now() + std::time::Duration::from_millis(1_500);
            let mut attempt = 0_u32;
            let result = loop {
                if let Err(err) = cancel.check() {
                    break Err(err);
                }
                let state = match inner
                    .state
                    .read()
                    .map_err(|_| crate::StoreError::StoreCorrupt)
                    .and_then(|guard| guard.clone().ok_or(crate::StoreError::Io))
                {
                    Ok(state) => state,
                    Err(err) => break Err(err),
                };
                let conn = connection.as_ref().expect("connection checked out");
                let wal_tx = match conn.unchecked_transaction() {
                    Ok(tx) => tx,
                    Err(_) => break Err(crate::StoreError::Io),
                };
                let wal_frontier = match crate::sqlite_state::read_journal_frontier_ro(conn) {
                    Ok(frontier) => frontier,
                    Err(err) => break Err(err),
                };
                let guard = match state.read() {
                    Ok(guard) => guard,
                    Err(_) => break Err(crate::StoreError::StoreCorrupt),
                };
                if wal_frontier != guard.committed_frontier() {
                    drop(guard);
                    drop(wal_tx);
                    if std::time::Instant::now() >= wait_deadline {
                        break Err(crate::StoreError::Io);
                    }
                    if attempt < 32 {
                        std::thread::yield_now();
                    } else {
                        std::thread::sleep(std::time::Duration::from_micros(250));
                    }
                    attempt = attempt.saturating_add(1);
                    continue;
                }
                let res = read(&guard, conn, cancel, identity);
                drop(wal_tx);
                break res;
            };
            if let Some(conn) = connection.take() {
                let clean = result.is_ok() && !cancel.is_cancelled();
                inner.return_connection(conn, identity.incarnation, clean);
            }
            result
        })
        .await
    }

    fn bind(&self, binding: ReadBinding, commit_epoch: u64) {
        self.inner.drain_pool();
        self.inner
            .incarnation
            .store(binding.incarnation, Ordering::SeqCst);
        self.inner
            .commit_epoch
            .store(commit_epoch, Ordering::SeqCst);
        if let Ok(mut current) = self.inner.binding.lock() {
            *current = Some(binding);
        }
    }

    fn bound_identity(&self) -> Result<ReadBinding, crate::StoreError> {
        let binding = self
            .inner
            .binding
            .lock()
            .map_err(|_| crate::StoreError::StoreCorrupt)?;
        binding.ok_or(crate::StoreError::Io)
    }

    /// One request-local flag; dropping its owner cancels queued or running reads.
    /// It carries no caller input, reader actor or persistent registration.
    pub fn cancellation_scope() -> (Arc<AtomicBool>, impl Drop + Send) {
        let flag = Arc::new(AtomicBool::new(false));
        (Arc::clone(&flag), CancelOnDrop(flag))
    }

    /// Run one synchronous read on a pooled WAL read-only connection.
    pub async fn read<T, F>(&self, read: F) -> Result<T, crate::StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteConnection, &ReadCancel) -> Result<T, crate::StoreError> + Send + 'static,
    {
        self.read_bound(move |connection, cancel, _| read(connection, cancel))
            .await
    }

    async fn read_bound<T, F>(&self, read: F) -> Result<T, crate::StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteConnection, &ReadCancel, ReadBinding) -> Result<T, crate::StoreError>
            + Send
            + 'static,
    {
        let inner = Arc::clone(&self.inner);
        let path = sqlite_path(&inner.data_dir);
        self.read_blocking_bound(move |cancel, identity| {
            let connection = inner.checkout_connection(&path)?;
            install_cancel(&connection, &cancel.0)?;
            let result = read(&connection, cancel, identity);
            let clean = result.is_ok() && !cancel.is_cancelled();
            inner.return_connection(connection, identity.incarnation, clean);
            result
        })
        .await
    }

    /// A blocking file/CAS read shares the SQL reader budget and maintenance
    /// fence, but opens no SQL connection. The closure owns both until exit.
    pub async fn read_blocking<T, F>(&self, read: F) -> Result<T, crate::StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&ReadCancel) -> Result<T, crate::StoreError> + Send + 'static,
    {
        self.read_blocking_bound(move |cancel, _| read(cancel))
            .await
    }

    async fn read_blocking_bound<T, F>(&self, read: F) -> Result<T, crate::StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&ReadCancel, ReadBinding) -> Result<T, crate::StoreError> + Send + 'static,
    {
        // Fixed lock order: the fair maintenance fence first, then the pool permit.
        let fence = Arc::clone(&self.inner.fence).read_owned().await;
        let permit = Arc::clone(&self.inner.permits)
            .acquire_owned()
            .await
            .map_err(|_| crate::StoreError::Io)?;
        let identity = self.bound_identity()?;
        let cancel = Arc::new(AtomicBool::new(false));
        let guard = CancelOnDrop(Arc::clone(&cancel));
        let joined = tokio::task::spawn_blocking(move || {
            let _fence = fence;
            let _permit = permit;
            let token = ReadCancel(cancel);
            token.check()?;
            read(&token, identity)
        });
        let result = joined.await.map_err(|_| crate::StoreError::Io)?;
        drop(guard);
        result
    }

    /// Only committed frontier and the binding; no projection or diagnostics work.
    pub async fn state(
        &self,
    ) -> Result<(u64, evertrace_domain::query::ReadDataIdentity), crate::StoreError> {
        self.read_bound(|connection, cancel, identity| {
            cancel.check()?;
            let transaction = connection
                .unchecked_transaction()
                .map_err(|_| crate::StoreError::Io)?;
            let frontier = crate::sqlite_state::read_persisted_frontier(connection)?;
            cancel.check()?;
            drop(transaction);
            Ok((
                frontier,
                evertrace_domain::query::ReadDataIdentity {
                    database_device: identity.file_identity.0,
                    database_inode: identity.file_identity.1,
                    incarnation: identity.incarnation,
                },
            ))
        })
        .await
    }

    /// One bounded history page through the authorized Need selection's journal position.
    pub async fn recall_ledger_page(
        &self,
        reference: evertrace_domain::query::ExactRecordRef,
        need_id: evertrace_domain::ids::RecallNeedId,
        after: u64,
        through: u64,
        limit: u16,
        state: evertrace_domain::query::ObjectReadState,
    ) -> Result<Option<evertrace_domain::query::RecallLedgerPage>, crate::StoreError> {
        self.read_bound(move |connection, cancel, identity| {
            use evertrace_domain::query::{HumanContentState, ReadDataIdentity, RecallLedgerPage};
            cancel.check()?;
            let transaction = connection
                .unchecked_transaction()
                .map_err(|_| crate::StoreError::Io)?;
            let frontier = crate::sqlite_state::read_persisted_frontier(connection)?;
            let current = ReadDataIdentity {
                database_device: identity.file_identity.0,
                database_inode: identity.file_identity.1,
                incarnation: identity.incarnation,
            };
            if frontier != state.frontier || current != state.data_identity {
                return Ok(None);
            }
            if after > through || through > frontier {
                return Err(crate::StoreError::InvalidInput);
            }
            let data = crate::sqlite_state::read_recall_ledger_page(
                connection, need_id, after, through, limit,
            )?;
            cancel.check()?;
            drop(transaction);
            let (content_state, records, next_scan) = match data {
                Some((records, next)) => (HumanContentState::Ready, records, next),
                None => (HumanContentState::Unavailable, Vec::new(), None),
            };
            Ok(Some(RecallLedgerPage {
                reference,
                content_state,
                records,
                next_scan,
            }))
        })
        .await
    }

    /// Bounded current membership candidates for one Task. The caller authorizes each endpoint.
    pub async fn task_workstream_refs(
        &self,
        task: evertrace_domain::ids::TaskId,
        after: Option<evertrace_domain::ids::WorkstreamId>,
        limit: usize,
        state: evertrace_domain::query::ObjectReadState,
    ) -> Result<Option<Vec<evertrace_domain::ids::WorkstreamId>>, crate::StoreError> {
        if !(1..=33).contains(&limit) {
            return Err(crate::StoreError::InvalidInput);
        }
        self.read_bound(move |connection, cancel, identity| {
            use crate::StoreError;
            cancel.check()?;
            let expected = state.data_identity;
            if identity.file_identity != (expected.database_device, expected.database_inode)
                || identity.incarnation != expected.incarnation
            {
                return Ok(None);
            }
            let rows = crate::sqlite_state::read_relation_neighbours(
                connection,
                state.frontier,
                &[task.to_string()],
                &["task_contains_workstream".into()],
                crate::search::RelationDirection::Outgoing,
                limit,
                after.map(|id| id.to_string()).as_deref(),
            )?;
            cancel.check()?;
            rows.map(|page| {
                page.edges
                    .into_iter()
                    .map(|row| {
                        row.target_id
                            .and_then(|id| id.parse().ok())
                            .ok_or(StoreError::StoreCorrupt)
                    })
                    .collect()
            })
            .transpose()
        })
        .await
    }

    /// Exact audit candidates only; the caller still owes current source authorization.
    pub async fn automatic_acceptance_refs(
        &self,
        after: Option<RevisionId>,
        limit: u16,
        state: evertrace_domain::query::ObjectReadState,
    ) -> Result<Option<(Vec<RevisionId>, Option<RevisionId>)>, crate::StoreError> {
        if !(1..=8).contains(&limit) {
            return Err(crate::StoreError::InvalidInput);
        }
        self.read_bound(move |connection, cancel, identity| {
            cancel.check()?;
            let expected = state.data_identity;
            if identity.file_identity != (expected.database_device, expected.database_inode)
                || identity.incarnation != expected.incarnation
            {
                return Ok(None);
            }
            let page = crate::sqlite_state::read_automatic_acceptance_refs(
                connection,
                state.frontier,
                after,
                usize::from(limit),
            )?;
            cancel.check()?;
            Ok(page)
        })
        .await
    }

    /// Bounded incoming edge candidates for one exact Procedure revision. Endpoints are not authorized here.
    pub async fn procedure_usage_refs(
        &self,
        revision: RevisionId,
        after: Option<RevisionId>,
        limit: u16,
        state: evertrace_domain::query::ObjectReadState,
    ) -> Result<Option<ProcedureUsageRefs>, crate::StoreError> {
        if !(1..=8).contains(&limit) {
            return Err(crate::StoreError::InvalidInput);
        }
        self.read_bound(move |connection, cancel, identity| {
            cancel.check()?;
            let expected = state.data_identity;
            if identity.file_identity != (expected.database_device, expected.database_inode)
                || identity.incarnation != expected.incarnation
            {
                return Ok(None);
            }
            let page = crate::sqlite_state::read_procedure_usage_refs(
                connection,
                state.frontier,
                revision,
                after,
                usize::from(limit),
            )?;
            cancel.check()?;
            Ok(page)
        })
        .await
    }

    /// Drain every reader lease, drop all pooled read connections, and block
    /// new readers. The returned guard is held across the closed backup window.
    pub async fn quiesce(&self) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        let guard = Arc::clone(&self.inner.fence).write_owned().await;
        self.inner.drain_pool();
        guard
    }

    pub async fn journal_rows(&self) -> Result<Vec<crate::JournalRow>, crate::StoreError> {
        self.read(|connection, _| crate::sqlite_state::read_all_rows(connection))
            .await
    }

    /// The first consistent read transaction of an LLM budget scan fixes the
    /// persistent frontier upper bound; later pages pass it back and never
    /// extend. No actor message or writer wait is involved, so a reader can
    /// never deadlock a backup that is waiting for the writer.
    pub async fn llm_budget_page(
        &self,
        day_start_us: i64,
        after: u64,
        requested_frontier: u64,
        bound: Option<u64>,
    ) -> Result<(u64, Vec<crate::JournalRow>), crate::StoreError> {
        self.read(move |connection, cancel| {
            cancel.check()?;
            let transaction = connection
                .unchecked_transaction()
                .map_err(|_| crate::StoreError::Io)?;
            let persisted = crate::sqlite_state::read_persisted_frontier(connection)?;
            let upper = match bound {
                Some(bound) => bound,
                None if requested_frontier == 0 => persisted,
                None => persisted.min(requested_frontier),
            };
            let rows =
                crate::sqlite_state::read_budget_page(connection, day_start_us, after, upper)?;
            drop(transaction);
            Ok((upper, rows))
        })
        .await
    }

    /// A search lease: a read fence plus bound identity so maintenance cannot
    /// close the store while a pinned snapshot is alive. It deliberately holds
    /// no pool permit: the permit belongs to each short SQL read, so several
    /// pinned snapshots cannot starve each other.
    pub(crate) async fn search_lease(&self) -> Result<StoreReadLease, crate::StoreError> {
        let fence = Arc::clone(&self.inner.fence).read_owned().await;
        let identity = self.bound_identity()?;
        Ok(StoreReadLease {
            inner: Arc::new(LeaseInner {
                identity,
                _fence: fence,
            }),
        })
    }

    pub(crate) fn writer_commit_epoch(
        &self,
        lease: &StoreReadLease,
    ) -> Result<Option<u64>, crate::StoreError> {
        if !lease.inner.identity.writer_bound {
            return Ok(None);
        }
        if self.inner.incarnation.load(Ordering::SeqCst) != lease.inner.identity.incarnation {
            return Err(crate::StoreError::StoreCorrupt);
        }
        Ok(Some(self.inner.commit_epoch.load(Ordering::SeqCst)))
    }

    pub async fn search_vectors(
        &self,
        expected_model: String,
        vector: Vec<f32>,
        filter: Option<String>,
        topk: usize,
    ) -> Result<Vec<crate::vector_index::VectorSearchHit>, crate::StoreError> {
        if topk == 0 || vector.is_empty() || expected_model.trim().is_empty() {
            return Ok(Vec::new());
        }
        let inner = Arc::clone(&self.inner);
        self.read_blocking_bound(move |cancel, identity| {
            cancel.check()?;
            inner.search_vectors_sync(identity, &expected_model, &vector, filter.as_deref(), topk)
        })
        .await
    }

    pub async fn existing_vector_hashes(
        &self,
        row_ids: Vec<String>,
    ) -> Result<std::collections::BTreeMap<String, String>, crate::StoreError> {
        if row_ids.is_empty() {
            return Ok(std::collections::BTreeMap::new());
        }
        let inner = Arc::clone(&self.inner);
        self.read_blocking_bound(move |cancel, identity| {
            cancel.check()?;
            inner.existing_vector_hashes_sync(identity, &row_ids)
        })
        .await
    }

    pub async fn existing_vector_hashes_for_model(
        &self,
        expected_model: String,
        expected_dimension: u32,
        row_ids: Vec<String>,
    ) -> Result<std::collections::BTreeMap<String, String>, crate::StoreError> {
        if row_ids.is_empty() || expected_model.trim().is_empty() || expected_dimension == 0 {
            return Ok(std::collections::BTreeMap::new());
        }
        let inner = Arc::clone(&self.inner);
        self.read_blocking_bound(move |cancel, identity| {
            cancel.check()?;
            inner.existing_vector_hashes_for_model_sync(
                identity,
                &expected_model,
                expected_dimension,
                &row_ids,
            )
        })
        .await
    }

    pub(crate) async fn lease_search_vectors(
        &self,
        lease: &StoreReadLease,
        expected_model: String,
        vector: Vec<f32>,
        filter: Option<String>,
        topk: usize,
    ) -> Result<Vec<crate::vector_index::VectorSearchHit>, crate::StoreError> {
        if topk == 0 || vector.is_empty() || expected_model.trim().is_empty() {
            return Ok(Vec::new());
        }
        let permit = Arc::clone(&self.inner.permits)
            .acquire_owned()
            .await
            .map_err(|_| crate::StoreError::Io)?;
        let identity = lease.inner.identity;
        if identity.writer_bound
            && self.inner.incarnation.load(Ordering::SeqCst) != identity.incarnation
        {
            return Err(crate::StoreError::StoreCorrupt);
        }
        let task_lease = lease.clone();
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let _lease = task_lease;
            let _permit = permit;
            inner.search_vectors_sync(identity, &expected_model, &vector, filter.as_deref(), topk)
        })
        .await
        .map_err(|_| crate::StoreError::Io)?
    }

    pub(crate) async fn lease_read<T>(
        &self,
        lease: &StoreReadLease,
        read: impl FnOnce(&SqliteConnection, &ReadCancel) -> Result<T, crate::StoreError>
        + Send
        + 'static,
    ) -> Result<T, crate::StoreError>
    where
        T: Send + 'static,
    {
        let permit = Arc::clone(&self.inner.permits)
            .acquire_owned()
            .await
            .map_err(|_| crate::StoreError::Io)?;
        let identity = lease.inner.identity;
        if identity.writer_bound
            && self.inner.incarnation.load(Ordering::SeqCst) != identity.incarnation
        {
            return Err(crate::StoreError::StoreCorrupt);
        }
        let task_lease = lease.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let guard = CancelOnDrop(Arc::clone(&cancel));
        let inner = Arc::clone(&self.inner);
        let path = sqlite_path(&inner.data_dir);
        let joined = tokio::task::spawn_blocking(move || {
            let _lease = task_lease;
            let _permit = permit;
            let connection = inner.checkout_connection(&path)?;
            install_cancel(&connection, &cancel)?;
            let token = ReadCancel(Arc::clone(&cancel));
            let result = read(&connection, &token);
            let clean = result.is_ok() && !token.is_cancelled();
            inner.return_connection(connection, identity.incarnation, clean);
            result
        });
        let result = joined.await.map_err(|_| crate::StoreError::Io)?;
        drop(guard);
        result
    }
}

#[derive(Clone)]
pub(crate) struct StoreReadLease {
    inner: Arc<LeaseInner>,
}

struct LeaseInner {
    identity: ReadBinding,
    _fence: tokio::sync::OwnedRwLockReadGuard<()>,
}

impl std::fmt::Debug for StoreReadHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoreReadHandle")
            .field("data_dir", &self.inner.data_dir)
            .field("incarnation", &self.incarnation())
            .finish()
    }
}

pub(crate) fn sqlite_path(data_dir: &Path) -> PathBuf {
    native_root(data_dir).join(crate::sqlite_state::SQLITE_FILE_NAME)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn cancelled_started_read_releases_the_fence_and_other_readers() {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        let writer = crate::JournalWriter::open(&data).await.unwrap();
        let readers = writer.read_handle();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn({
            let readers = readers.clone();
            async move {
                readers
                    .read(move |connection, cancel| {
                        started_tx.send(()).unwrap();
                        for _ in 0..1_000_000 {
                            cancel.check()?;
                            connection
                                .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                                .map_err(|_| crate::StoreError::Io)?;
                        }
                        Ok(())
                    })
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("blocking read actually started")
            .expect("read started");
        task.abort();
        let _ = task.await;
        let guard = tokio::time::timeout(Duration::from_secs(5), readers.quiesce())
            .await
            .expect("cancelled read drained");
        drop(guard);
        let (first, second) = tokio::join!(
            readers.read(|connection, _| crate::sqlite_state::read_persisted_frontier(connection)),
            readers.read(|connection, _| crate::sqlite_state::read_persisted_frontier(connection))
        );
        first.unwrap();
        second.unwrap();
        drop(writer);
    }
    #[tokio::test]
    async fn read_pool_caps_concurrent_connections_reuses_and_drains_on_quiesce() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let writer = crate::JournalWriter::open(&root).await.unwrap();
        let readers = writer.read_handle();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::channel(READ_POOL_CAP);
        let mut releases = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..READ_POOL_CAP {
            let readers = readers.clone();
            let started_tx = started_tx.clone();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            releases.push(release_tx);
            tasks.push(tokio::spawn(async move {
                readers
                    .read(move |connection, _| {
                        started_tx.try_send(()).unwrap();
                        let _ = release_rx.recv();
                        crate::sqlite_state::read_persisted_frontier(connection)
                    })
                    .await
            }));
        }
        for _ in 0..READ_POOL_CAP {
            started_rx.recv().await.unwrap();
        }
        let (extra_tx, mut extra_rx) = tokio::sync::oneshot::channel();
        let extra = tokio::spawn({
            let readers = readers.clone();
            async move {
                readers
                    .read(move |connection, _| {
                        extra_tx.send(()).ok();
                        crate::sqlite_state::read_persisted_frontier(connection)
                    })
                    .await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut extra_rx)
                .await
                .is_err()
        );
        releases.pop().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), &mut extra_rx)
            .await
            .expect("a freed permit must serve the queued read")
            .unwrap();
        for release in releases {
            release.send(()).unwrap();
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        extra.await.unwrap().unwrap();
        assert!(!readers.inner.pool.lock().unwrap().is_empty());
        let guard = readers.quiesce().await;
        assert!(readers.inner.pool.lock().unwrap().is_empty());
        drop(guard);
        drop(writer);
    }
}
