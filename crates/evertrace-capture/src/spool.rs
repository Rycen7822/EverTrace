use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use evertrace_domain::evidence::{SourceInstanceId, SourceRevision};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::MaintenanceGuard;
use crate::frame::{
    DecodedFrame, SpoolFrameError, SpoolRecord, decode_validated_record_body, encode_frame,
    scan_frames,
};

const ACTIVE_NAME: &str = "active.open";
const ISOLATED_PREFIX: &str = "isolated-";
const MARKER_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpoolLimits {
    pub high_watermark_bytes: u64,
    pub low_watermark_bytes: u64,
    pub max_main_files: u32,
    pub emergency_slots: u16,
}

impl SpoolLimits {
    pub fn validate(self) -> Result<Self, SpoolError> {
        if self.low_watermark_bytes == 0
            || self.high_watermark_bytes < self.low_watermark_bytes
            || self.max_main_files == 0
            || self.emergency_slots == 0
            || self.emergency_slots > 64
        {
            return Err(SpoolError::InvalidConfiguration);
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureGapMarker {
    pub marker_id: String,
    pub source_ref: String,
    pub session_ref: String,
    pub turn_ref: Option<String>,
    pub tool_ref: Option<String>,
    pub failure_reason: GapReason,
    pub redacted_fingerprint: String,
    pub attempted_bytes: u64,
    pub last_durable_watermark: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    MainPressure,
    MainUnavailable,
    CorruptSegment,
    RecoveryUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GapEvidence {
    pub quarantined_file: PathBuf,
    pub reason: GapReason,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecoveryReport {
    pub repaired_tail_bytes: u64,
    pub gaps: Vec<GapEvidence>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SpoolBackupFileKind {
    Normal,
    Isolated,
    EmergencyGap,
    Quarantine,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SpoolBackupFile {
    pub relative_path: PathBuf,
    pub kind: SpoolBackupFileKind,
    pub device: u64,
    pub inode: u64,
    pub length: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub changed_seconds: i64,
    pub changed_nanoseconds: i64,
    pub frame_count: u32,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SpoolBackupDirectory {
    pub relative_path: PathBuf,
    pub device: u64,
    pub inode: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub changed_seconds: i64,
    pub changed_nanoseconds: i64,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SpoolBackupSourceWatermark {
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub source_sequence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpoolBackupBoundary {
    pub files: Vec<SpoolBackupFile>,
    pub directories: Vec<SpoolBackupDirectory>,
    pub cas_refs: BTreeSet<String>,
    pub source_watermarks: Vec<SpoolBackupSourceWatermark>,
    pub spool_generations: Vec<u64>,
    pub normal_frame_count: u32,
    pub isolated_frame_count: u32,
    pub emergency_gap_count: u32,
    pub quarantine_count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpoolBackupSemantic {
    pub frame_count: u32,
    pub cas_refs: BTreeSet<String>,
    pub source_watermarks: Vec<SpoolBackupSourceWatermark>,
    pub spool_generations: Vec<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableWrite {
    pub end_watermark: u64,
    pub frame_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedFrame {
    pub record: SpoolRecord,
    pub byte_start: u64,
    pub byte_end: u64,
}

#[derive(Debug)]
pub struct SealedSegment {
    path: PathBuf,
    file: File,
    device: u64,
    inode: u64,
    length: u64,
    frames: Vec<SealedFrame>,
    end_offset: u64,
    identity: (u64, u64, u64, i64, i64, i64, i64),
}

/// Volatile committed prefix; never survives restart or authorizes another inode.
#[derive(Clone, Debug)]
pub struct SpoolReadCursor {
    path: PathBuf,
    identity: (u64, u64, u64, i64, i64, i64, i64),
    offset: u64,
}

#[derive(Debug)]
pub struct PendingGapMarker {
    marker: CaptureGapMarker,
    path: PathBuf,
    file: File,
    device: u64,
    inode: u64,
    length: u64,
}

impl PendingGapMarker {
    pub const fn marker(&self) -> &CaptureGapMarker {
        &self.marker
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug)]
pub struct PendingQuarantine {
    path: PathBuf,
    file: File,
    device: u64,
    inode: u64,
    length: u64,
    fingerprint: String,
}

impl PendingQuarantine {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub const fn device(&self) -> u64 {
        self.device
    }

    pub const fn inode(&self) -> u64 {
        self.inode
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl SealedSegment {
    pub fn continuation(&self) -> Result<Option<SpoolReadCursor>, SpoolError> {
        if self.end_offset == self.length {
            return Ok(None);
        }
        Ok(Some(SpoolReadCursor {
            path: self.path.clone(),
            identity: self.identity,
            offset: self.end_offset,
        }))
    }

    pub fn complete(&self) -> bool {
        self.end_offset == self.length
    }
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn frames(&self) -> &[SealedFrame] {
        &self.frames
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    fn validate_identity(&self) -> Result<(), SpoolError> {
        let path_metadata = fs::symlink_metadata(&self.path).map_err(map_io)?;
        validate_owned_file_metadata(&path_metadata)?;
        let opened = self.file.metadata().map_err(map_io)?;
        if path_metadata.dev() != self.device
            || path_metadata.ino() != self.inode
            || opened.dev() != self.device
            || opened.ino() != self.inode
            || opened.len() != self.length
            || segment_identity(&path_metadata) != self.identity
            || segment_identity(&opened) != self.identity
        {
            return Err(SpoolError::IdentityChanged);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct DurableSpool {
    root: PathBuf,
    main_dir: PathBuf,
    emergency_dir: PathBuf,
    quarantine_dir: PathBuf,
    limits: SpoolLimits,
    last_watermark: u64,
}

// Close alone can leave a flock held by a descriptor inherited during fork,
// even with CLOEXEC. A directory critical section belongs to this caller.
struct DirectoryUnlock<'a>(&'a File);

impl Drop for DirectoryUnlock<'_> {
    fn drop(&mut self) {
        let _ = FileExt::unlock(self.0);
    }
}

#[test]
fn directory_critical_section_releases_with_an_inherited_descriptor() {
    let path =
        std::env::temp_dir().join(format!("evertrace-directory-lock-{}", uuid::Uuid::now_v7()));
    ensure_directory(&path).unwrap();
    let inherited = {
        let directory = File::open(&path).unwrap();
        FileExt::lock_exclusive(&directory).unwrap();
        let _unlock = DirectoryUnlock(&directory);
        // A duplicate shares the same open file description, just as fork does.
        directory.try_clone().unwrap()
    };
    let reader = File::open(&path).unwrap();
    let acquired = FileExt::try_lock_shared(&reader);
    drop(reader);
    drop(inherited);
    fs::remove_dir(&path).unwrap();
    assert!(
        acquired.is_ok(),
        "directory lock outlived its critical section"
    );
}

impl DurableSpool {
    pub fn open(
        root: impl Into<PathBuf>,
        limits: SpoolLimits,
    ) -> Result<(Self, RecoveryReport), SpoolError> {
        let root = root.into();
        let limits = limits.validate()?;
        ensure_directory(&root)?;
        let main_dir = root.join("main");
        let emergency_dir = root.join("emergency");
        let quarantine_dir = root.join("quarantine");
        for path in [&main_dir, &emergency_dir, &quarantine_dir] {
            ensure_directory(path)?;
        }
        let mut spool = Self {
            root,
            main_dir,
            emergency_dir,
            quarantine_dir,
            limits,
            last_watermark: 0,
        };
        let report = spool.recover()?;
        Ok((spool, report))
    }

    pub fn open_read_only(
        root: impl Into<PathBuf>,
        limits: SpoolLimits,
    ) -> Result<Self, SpoolError> {
        let root = root.into();
        let limits = limits.validate()?;
        let spool = Self {
            main_dir: root.join("main"),
            emergency_dir: root.join("emergency"),
            quarantine_dir: root.join("quarantine"),
            root,
            limits,
            last_watermark: 0,
        };
        spool.validate_directories()?;
        Ok(spool)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn active_path(&self) -> PathBuf {
        self.main_dir.join(ACTIVE_NAME)
    }

    pub const fn last_durable_watermark(&self) -> u64 {
        self.last_watermark
    }

    /// Seals the exact pre-backup Hook prefix while the caller owns the data-root
    /// exclusive fence. New Hook frames can use a new active file after the guard drops.
    pub fn freeze_backup_boundary(
        &mut self,
        guard: &MaintenanceGuard,
        generation: u64,
    ) -> Result<SpoolBackupBoundary, SpoolError> {
        let data_dir = self.root.parent().ok_or(SpoolError::InvalidConfiguration)?;
        guard
            .require_exclusive_for(data_dir)
            .map_err(|_| SpoolError::IdentityChanged)?;
        self.seal_active(generation)?;

        let configured_limit = usize::try_from(self.limits.max_main_files)
            .map_err(|_| SpoolError::InvalidConfiguration)?;
        let normal = self.sealed_segments(configured_limit)?;
        let isolated = self.isolated_segments(configured_limit)?;
        if normal
            .len()
            .checked_add(isolated.len())
            .is_none_or(|count| count > configured_limit)
        {
            return Err(SpoolError::ResourceExhausted);
        }
        let gap_handles =
            self.pending_gap_marker_handles(usize::from(self.limits.emergency_slots))?;
        let quarantine = self.backup_quarantine(configured_limit)?;

        let mut files = Vec::new();
        let mut cas_refs = BTreeSet::new();
        let mut source_watermarks: BTreeMap<(SourceInstanceId, SourceRevision), u64> =
            BTreeMap::new();
        let mut spool_generations = BTreeSet::new();
        let mut normal_frame_count = 0_u32;
        let mut isolated_frame_count = 0_u32;
        for (segments, kind, count) in [
            (
                &normal,
                SpoolBackupFileKind::Normal,
                &mut normal_frame_count,
            ),
            (
                &isolated,
                SpoolBackupFileKind::Isolated,
                &mut isolated_frame_count,
            ),
        ] {
            for segment in segments {
                *count = count
                    .checked_add(
                        u32::try_from(segment.frames.len())
                            .map_err(|_| SpoolError::ResourceExhausted)?,
                    )
                    .ok_or(SpoolError::ResourceExhausted)?;
                for frame in &segment.frames {
                    let (body, _) = decode_validated_record_body(&frame.record)?;
                    cas_refs.insert(body.cas_ref.clone());
                    source_watermarks
                        .entry((body.source_instance_id, body.source_revision))
                        .and_modify(|sequence| *sequence = (*sequence).max(body.source_sequence))
                        .or_insert(body.source_sequence);
                    spool_generations.insert(frame.record.spool_generation);
                }
                files.push(backup_file(
                    &self.root,
                    segment.path(),
                    &segment.file,
                    kind,
                    u32::try_from(segment.frames.len())
                        .map_err(|_| SpoolError::ResourceExhausted)?,
                )?);
            }
        }
        for handle in &gap_handles {
            files.push(backup_file(
                &self.root,
                handle.path(),
                &handle.file,
                SpoolBackupFileKind::EmergencyGap,
                0,
            )?);
        }
        for handle in &quarantine {
            files.push(backup_file(
                &self.root,
                handle.path(),
                &handle.file,
                SpoolBackupFileKind::Quarantine,
                0,
            )?);
        }
        files.sort();
        if files
            .windows(2)
            .any(|pair| pair[0].relative_path == pair[1].relative_path)
        {
            return Err(SpoolError::Corrupt);
        }
        let mut directories = [
            self.main_dir.as_path(),
            self.emergency_dir.as_path(),
            self.quarantine_dir.as_path(),
        ]
        .into_iter()
        .map(|path| backup_directory(&self.root, path))
        .collect::<Result<Vec<_>, _>>()?;
        directories.sort();
        Ok(SpoolBackupBoundary {
            files,
            directories,
            cas_refs,
            source_watermarks: source_watermarks
                .into_iter()
                .map(|((source_instance_id, source_revision), source_sequence)| {
                    SpoolBackupSourceWatermark {
                        source_instance_id,
                        source_revision,
                        source_sequence,
                    }
                })
                .collect(),
            spool_generations: spool_generations.into_iter().collect(),
            normal_frame_count,
            isolated_frame_count,
            emergency_gap_count: u32::try_from(gap_handles.len())
                .map_err(|_| SpoolError::ResourceExhausted)?,
            quarantine_count: u32::try_from(quarantine.len())
                .map_err(|_| SpoolError::ResourceExhausted)?,
        })
    }

    pub fn append(&mut self, record: &SpoolRecord) -> Result<DurableWrite, SpoolError> {
        self.validate_directories()?;
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::lock_exclusive(&directory_lock).map_err(map_io)?;
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        let frame = encode_frame(record)?;
        let usage = self.main_usage()?;
        let frame_bytes = u64::try_from(frame.len()).map_err(|_| SpoolError::ResourceExhausted)?;
        let path = self.active_path();
        let active_exists = owned_file_exists(&path)?;
        if (!active_exists && usage.files >= u64::from(self.limits.max_main_files))
            || usage.bytes.saturating_add(frame_bytes) > self.limits.high_watermark_bytes
        {
            return Err(SpoolError::Pressure);
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .mode(0o600)
            .open(&path)
            .map_err(map_write_error)?;
        validate_owned_file(&path, &file)?;
        if active_exists {
            validate_active_file(&path, &mut file, self.limits.high_watermark_bytes)?;
        }
        file.write_all(&frame).map_err(map_write_error)?;
        file.sync_data().map_err(map_write_error)?;
        if !active_exists {
            File::open(&self.main_dir)
                .and_then(|directory| directory.sync_all())
                .map_err(map_write_error)?;
        }
        self.last_watermark = file.metadata().map_err(map_io)?.len();
        Ok(DurableWrite {
            end_watermark: self.last_watermark,
            frame_bytes,
        })
    }

    /// Publishes one complete frame as its own claimed sealed segment without touching
    /// the ordinary active Hook segment.
    pub fn append_isolated_sealed(
        &self,
        record: &SpoolRecord,
        routing_hint: &str,
    ) -> Result<SealedSegment, SpoolError> {
        if routing_hint.is_empty()
            || routing_hint.len() > 96
            || !routing_hint
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(SpoolError::InvalidConfiguration);
        }
        self.validate_directories()?;
        let frame = encode_frame(record)?;
        let frame_bytes = u64::try_from(frame.len()).map_err(|_| SpoolError::ResourceExhausted)?;
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::lock_exclusive(&directory_lock).map_err(map_io)?;
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        let existing_prefix = format!("{ISOLATED_PREFIX}{routing_hint}-");
        for entry in fs::read_dir(&self.main_dir).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(&existing_prefix))
            {
                return Err(SpoolError::DuplicateRecord);
            }
        }
        let usage = self.main_usage()?;
        if usage.files >= u64::from(self.limits.max_main_files)
            || usage.bytes.saturating_add(frame_bytes) > self.limits.high_watermark_bytes
        {
            return Err(SpoolError::Pressure);
        }
        let destination = unique_path(
            &self.main_dir,
            &format!("{ISOLATED_PREFIX}{routing_hint}"),
            ".sealed",
        )?;
        let publish = (|| {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .read(true)
                .mode(0o600)
                .open(&destination)
                .map_err(map_write_error)?;
            file.write_all(&frame).map_err(map_write_error)?;
            file.sync_data().map_err(map_write_error)?;
            FileExt::lock_exclusive(&file).map_err(map_io)?;
            File::open(&self.main_dir)
                .and_then(|directory| directory.sync_all())
                .map_err(map_write_error)?;
            let metadata = file.metadata().map_err(map_io)?;
            Ok::<_, SpoolError>((file, metadata))
        })();
        let (file, metadata) = match publish {
            Ok(value) => value,
            Err(error) => {
                let _ = fs::remove_file(&destination);
                let _ = File::open(&self.main_dir).and_then(|directory| directory.sync_all());
                return Err(error);
            }
        };
        Ok(SealedSegment {
            path: destination,
            file,
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            end_offset: metadata.len(),
            identity: segment_identity(&metadata),
            frames: vec![SealedFrame {
                record: record.clone(),
                byte_start: 0,
                byte_end: frame_bytes,
            }],
        })
    }

    pub fn read_active(&self) -> Result<Vec<DecodedFrame>, SpoolError> {
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::lock_shared(&directory_lock).map_err(map_io)?;
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        let path = self.active_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let bytes = read_owned_file(&path)?;
                let scan = scan_frames(&bytes)?;
                if scan.incomplete_tail {
                    return Err(SpoolError::Corrupt);
                }
                Ok(scan.frames)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(map_io(error)),
        }
    }

    /// Bounded read-only lookup across active and sealed durable segments.
    pub fn find_durable_record(
        &self,
        spool_record_id: &str,
        max_segments: usize,
        max_bytes: u64,
    ) -> Result<Option<SpoolRecord>, SpoolError> {
        if spool_record_id.is_empty() {
            return Err(SpoolError::InvalidConfiguration);
        }
        let mut found = None;
        self.visit_durable_records(max_segments, max_bytes, true, |record| {
            if record.spool_record_id == spool_record_id {
                found = Some(record.clone());
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// Bounded read-only scan. A concurrent exclusive owner returns `Busy`.
    pub fn read_durable_records(
        &self,
        max_segments: usize,
        max_bytes: u64,
    ) -> Result<Vec<SpoolRecord>, SpoolError> {
        let mut records = Vec::new();
        self.visit_durable_records(max_segments, max_bytes, false, |record| {
            records.push(record.clone());
            Ok(())
        })?;
        Ok(records)
    }

    /// Bounded intersection of durable spool CAS references with a caller-owned candidate set.
    pub fn durable_cas_refs_intersect(
        &self,
        candidates: &BTreeSet<String>,
        max_segments: usize,
        max_bytes: u64,
    ) -> Result<BTreeSet<String>, SpoolError> {
        let mut retained = BTreeSet::new();
        self.visit_durable_records(max_segments, max_bytes, true, |record| {
            let (body, _) = decode_validated_record_body(record)?;
            if candidates.contains(&body.cas_ref) {
                retained.insert(body.cas_ref);
            }
            Ok(())
        })?;
        Ok(retained)
    }

    /// GC cannot interpret quarantined bytes as an empty reference set. Any
    /// entry, including an unrecognized filename, makes this round inconclusive.
    pub fn gc_cas_refs_intersect(
        &self,
        candidates: &BTreeSet<String>,
        max_segments: usize,
        max_bytes: u64,
    ) -> Result<BTreeSet<String>, SpoolError> {
        self.validate_directories()?;
        if fs::read_dir(&self.quarantine_dir)
            .map_err(map_io)?
            .next()
            .is_some()
        {
            return Err(SpoolError::Corrupt);
        }
        self.durable_cas_refs_intersect(candidates, max_segments, max_bytes)
    }

    fn visit_durable_records(
        &self,
        max_segments: usize,
        max_bytes: u64,
        wait_for_lock: bool,
        mut visit: impl FnMut(&SpoolRecord) -> Result<(), SpoolError>,
    ) -> Result<(), SpoolError> {
        if max_segments == 0 || max_bytes == 0 {
            return Err(SpoolError::InvalidConfiguration);
        }
        self.validate_directories()?;
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        if wait_for_lock {
            FileExt::lock_shared(&directory_lock).map_err(map_io)?;
        } else {
            FileExt::try_lock_shared(&directory_lock).map_err(map_busy)?;
        }
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.main_dir).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).map_err(map_io)?;
            validate_owned_file_metadata(&metadata)?;
            let is_active = entry.file_name() == ACTIVE_NAME;
            if !is_active && path.extension().is_none_or(|value| value != "sealed") {
                return Err(SpoolError::Corrupt);
            }
            if paths
                .len()
                .checked_add(1)
                .is_none_or(|count| count > max_segments)
            {
                return Err(SpoolError::ResourceExhausted);
            }
            paths.push((!is_active, path, metadata));
        }
        paths.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
        let mut consumed = 0_u64;
        let mut record_ids = BTreeSet::new();
        for (_, path, metadata) in paths {
            let length = metadata.len();
            let next_consumed = consumed
                .checked_add(length)
                .filter(|value| *value <= max_bytes)
                .ok_or(SpoolError::ResourceExhausted)?;
            let remaining = max_bytes
                .checked_sub(consumed)
                .ok_or(SpoolError::ResourceExhausted)?;
            let bytes = read_owned_file_exact(&path, &metadata, remaining)?;
            consumed = next_consumed;
            let scan = scan_frames(&bytes)?;
            if scan.incomplete_tail || scan.complete_length != length {
                return Err(SpoolError::Corrupt);
            }
            for frame in scan.frames {
                if !record_ids.insert(frame.record.spool_record_id.clone()) {
                    return Err(SpoolError::DuplicateRecord);
                }
                visit(&frame.record)?;
            }
        }
        Ok(())
    }

    pub fn seal_active(&mut self, generation: u64) -> Result<Option<PathBuf>, SpoolError> {
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::try_lock_exclusive(&directory_lock).map_err(map_busy)?;
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        let active = self.active_path();
        let metadata = match fs::symlink_metadata(&active) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(map_io(error)),
        };
        validate_owned_file_metadata(&metadata)?;
        if metadata.len() == 0 {
            return Ok(None);
        }
        let destination = unique_path(&self.main_dir, &format!("segment-{generation}"), ".sealed")?;
        fs::rename(&active, &destination).map_err(map_io)?;
        File::open(&self.main_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(map_io)?;
        self.last_watermark = 0;
        Ok(Some(destination))
    }

    pub fn sealed_segments(&self, limit: usize) -> Result<Vec<SealedSegment>, SpoolError> {
        self.claimed_segments(limit, false, None)
    }

    pub fn isolated_segments(&self, limit: usize) -> Result<Vec<SealedSegment>, SpoolError> {
        self.claimed_segments(limit, true, None)
    }

    pub fn sealed_page(
        &self,
        cursor: Option<&SpoolReadCursor>,
    ) -> Result<Vec<SealedSegment>, SpoolError> {
        self.claimed_segments(1, false, Some(cursor))
    }

    /// Ordinary ingress preserves an invalid frame's entire carrier before
    /// yielding to reconciliation. Unlike `recover`, this never truncates a
    /// tail (including any complete frames preceding it).
    pub fn ingest_page(
        &self,
        cursor: Option<&SpoolReadCursor>,
    ) -> Result<Vec<SealedSegment>, SpoolError> {
        self.claimed_segments_inner(1, false, Some(cursor), true)
    }

    fn claimed_segments(
        &self,
        limit: usize,
        isolated: bool,
        page: Option<Option<&SpoolReadCursor>>,
    ) -> Result<Vec<SealedSegment>, SpoolError> {
        self.claimed_segments_inner(limit, isolated, page, false)
    }

    fn claimed_segments_inner(
        &self,
        limit: usize,
        isolated: bool,
        page: Option<Option<&SpoolReadCursor>>,
        preserve_corruption: bool,
    ) -> Result<Vec<SealedSegment>, SpoolError> {
        let configured_limit = usize::try_from(self.limits.max_main_files)
            .map_err(|_| SpoolError::InvalidConfiguration)?;
        if limit == 0 || limit > configured_limit.max(64) {
            return Err(SpoolError::InvalidConfiguration);
        }
        self.validate_directories()?;
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::try_lock_shared(&directory_lock).map_err(map_busy)?;
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.main_dir).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            let path = entry.path();
            if entry.file_name() == ACTIVE_NAME {
                continue;
            }
            let is_isolated = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(ISOLATED_PREFIX));
            if is_isolated != isolated {
                continue;
            }
            let metadata = fs::symlink_metadata(&path).map_err(map_io)?;
            validate_owned_file_metadata(&metadata)?;
            if path.extension().is_none_or(|value| value != "sealed") {
                return Err(SpoolError::Corrupt);
            }
            paths.push(path);
            if paths.len() > configured_limit {
                return Err(SpoolError::ResourceExhausted);
            }
        }
        paths.sort();
        if let Some(Some(cursor)) = page {
            if !paths.contains(&cursor.path) {
                return Err(SpoolError::IdentityChanged);
            }
            paths.retain(|path| *path == cursor.path);
        }
        let mut claimed = Vec::new();
        for path in paths {
            if claimed.len() == limit {
                break;
            }
            let before = fs::symlink_metadata(&path).map_err(map_io)?;
            validate_owned_file_metadata(&before)?;
            if before.len() == 0 || before.len() > self.limits.high_watermark_bytes {
                return Err(SpoolError::Corrupt);
            }
            let file = File::open(&path).map_err(map_io)?;
            validate_owned_file(&path, &file)?;
            match FileExt::try_lock_exclusive(&file) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(map_io(error)),
            }
            let opened = file.metadata().map_err(map_io)?;
            if let Some(Some(cursor)) = page
                && segment_identity(&opened) != cursor.identity
            {
                return Err(SpoolError::IdentityChanged);
            }
            claimed.push((path, file, opened));
        }
        drop(_directory_unlock);
        drop(directory_lock);
        let mut segments = Vec::new();
        for (path, mut file, opened) in claimed {
            let start = page.flatten().map_or(0, |cursor| cursor.offset);
            file.seek(SeekFrom::Start(start)).map_err(map_io)?;
            let available = opened.len().checked_sub(start).ok_or(SpoolError::Corrupt)?;
            let read_length = if page.is_some() {
                available.min(8 * 1024 * 1024)
            } else {
                available
            };
            let capacity =
                usize::try_from(read_length).map_err(|_| SpoolError::ResourceExhausted)?;
            let mut bytes = Vec::with_capacity(capacity);
            std::io::Read::by_ref(&mut file)
                .take(read_length)
                .read_to_end(&mut bytes)
                .map_err(map_io)?;
            let scan = scan_frames(&bytes);
            let invalid = match &scan {
                Ok(scan) => {
                    (read_length == available && scan.incomplete_tail) || scan.frames.is_empty()
                }
                Err(_) => true,
            };
            if preserve_corruption && invalid {
                // The segment claim remains held. Hook never writes sealed
                // files; recheck identity under the directory lock before the
                // recoverable rename. Crashes on either side retain all bytes.
                let directory = File::open(&self.main_dir).map_err(map_io)?;
                FileExt::try_lock_exclusive(&directory).map_err(map_busy)?;
                let _directory_unlock = DirectoryUnlock(&directory);
                validate_owned_file(&path, &file)?;
                if segment_identity(&file.metadata().map_err(map_io)?) != segment_identity(&opened)
                    || segment_identity(&fs::symlink_metadata(&path).map_err(map_io)?)
                        != segment_identity(&opened)
                {
                    return Err(SpoolError::IdentityChanged);
                }
                self.quarantine(&path)?;
                return Err(SpoolError::RecoveryRequired);
            }
            let scan = scan?;
            if (read_length == available && scan.incomplete_tail) || scan.frames.is_empty() {
                return Err(SpoolError::Corrupt);
            }
            let mut offset = start;
            let mut remaining_cas = 60 * 1024 * 1024_u64;
            let frames = scan
                .frames
                .into_iter()
                .take(if page.is_some() { 256 } else { usize::MAX })
                .take_while(|frame| {
                    if page.is_none() {
                        return true;
                    }
                    let Ok((body, _)) = decode_validated_record_body(&frame.record) else {
                        return true;
                    };
                    let needed = body.protected_length.saturating_add(4096);
                    if needed > remaining_cas {
                        return false;
                    }
                    remaining_cas -= needed;
                    true
                })
                .map(|frame| {
                    let start = offset;
                    offset = offset
                        .checked_add(frame.frame_length)
                        .ok_or(SpoolError::ResourceExhausted)?;
                    Ok(SealedFrame {
                        record: frame.record,
                        byte_start: start,
                        byte_end: offset,
                    })
                })
                .collect::<Result<Vec<_>, SpoolError>>()?;
            if frames.is_empty() {
                return Err(SpoolError::ResourceExhausted);
            }
            if segment_identity(&file.metadata().map_err(map_io)?) != segment_identity(&opened)
                || segment_identity(&fs::symlink_metadata(&path).map_err(map_io)?)
                    != segment_identity(&opened)
            {
                return Err(SpoolError::IdentityChanged);
            }
            segments.push(SealedSegment {
                path,
                file,
                device: opened.dev(),
                inode: opened.ino(),
                length: opened.len(),
                frames,
                end_offset: offset,
                identity: segment_identity(&opened),
            });
        }
        Ok(segments)
    }

    pub fn acknowledge_segment(
        &self,
        segment: SealedSegment,
        committed_frames: usize,
    ) -> Result<(), SpoolError> {
        self.acknowledge_claimed_segment(&segment, committed_frames)
    }

    pub fn acknowledge_claimed_segment(
        &self,
        segment: &SealedSegment,
        committed_frames: usize,
    ) -> Result<(), SpoolError> {
        if !segment.complete() || committed_frames != segment.frames.len() || committed_frames == 0
        {
            return Err(SpoolError::InvalidAcknowledgement);
        }
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::try_lock_exclusive(&directory_lock).map_err(map_busy)?;
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        segment.validate_identity()?;
        fs::remove_file(&segment.path).map_err(map_io)?;
        File::open(&self.main_dir)
            .and_then(|directory| directory.sync_all())
            .map_err(map_io)
    }

    /// Preserve the whole claimed carrier when a complete frame fails semantic verification.
    /// This is not an acknowledgement; the existing quarantine/gap consumer owns recovery.
    pub fn quarantine_segment(&self, segment: SealedSegment) -> Result<(), SpoolError> {
        let directory = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::try_lock_exclusive(&directory).map_err(map_busy)?;
        let _directory_unlock = DirectoryUnlock(&directory);
        segment.validate_identity()?;
        self.quarantine(&segment.path)?;
        Ok(())
    }

    pub fn recover(&mut self) -> Result<RecoveryReport, SpoolError> {
        self.validate_directories()?;
        let directory_lock = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::lock_exclusive(&directory_lock).map_err(map_io)?;
        let _directory_unlock = DirectoryUnlock(&directory_lock);
        let mut report = RecoveryReport::default();
        let mut sealed = Vec::new();
        for entry in fs::read_dir(&self.main_dir).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            let path = entry.path();
            if entry.file_name() == ACTIVE_NAME {
                continue;
            }
            let metadata = fs::symlink_metadata(&path).map_err(map_io)?;
            validate_owned_file_metadata(&metadata)?;
            if path.extension().is_none_or(|value| value != "sealed") {
                return Err(SpoolError::Corrupt);
            }
            sealed.push(path);
        }
        sealed.sort();
        for path in sealed {
            let bytes = read_owned_file(&path)?;
            let invalid = match scan_frames(&bytes) {
                Ok(scan) => scan.incomplete_tail || scan.frames.is_empty(),
                Err(_) => true,
            };
            if invalid {
                self.quarantine(&path)?;
            }
        }
        let active = self.active_path();
        match fs::symlink_metadata(&active) {
            Ok(metadata) => {
                validate_owned_file_metadata(&metadata)?;
                let mut file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&active)
                    .map_err(map_io)?;
                validate_owned_file(&active, &file)?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(map_io)?;
                match scan_frames(&bytes) {
                    Ok(scan) if scan.incomplete_tail => {
                        let old = bytes.len() as u64;
                        file.set_len(scan.complete_length).map_err(map_io)?;
                        file.seek(SeekFrom::Start(scan.complete_length))
                            .map_err(map_io)?;
                        file.sync_data().map_err(map_io)?;
                        report.repaired_tail_bytes = old.saturating_sub(scan.complete_length);
                        self.last_watermark = scan.complete_length;
                    }
                    Ok(scan) => self.last_watermark = scan.complete_length,
                    Err(_) => {
                        drop(file);
                        self.quarantine(&active)?;
                        self.last_watermark = 0;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(map_io(error)),
        }
        report.gaps = self.quarantine_evidence()?;
        Ok(report)
    }

    pub fn validate_active_without_repair(&self) -> Result<(), SpoolError> {
        self.validate_directories()?;
        let directory = File::open(&self.main_dir).map_err(map_io)?;
        FileExt::lock_shared(&directory).map_err(map_io)?;
        let _directory_unlock = DirectoryUnlock(&directory);
        let path = self.active_path();
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(map_io(error)),
            Ok(metadata) => {
                validate_owned_file_metadata(&metadata)?;
                let mut file = File::open(&path).map_err(map_io)?;
                validate_owned_file(&path, &file)?;
                validate_active_file(&path, &mut file, self.limits.high_watermark_bytes)
            }
        }
    }

    pub fn write_gap_marker(&self, marker: &CaptureGapMarker) -> Result<PathBuf, SpoolError> {
        validate_marker(marker)?;
        validate_directory(&self.root)?;
        validate_directory(&self.emergency_dir)?;
        let body = encode_marker_body(marker)?;
        let mut digest = Sha256::new();
        digest.update(b"evertrace.capture.gap.v1");
        digest.update(&body);
        let checksum: [u8; 32] = digest.finalize().into();
        let mut encoded = Vec::with_capacity(2 + 4 + body.len() + checksum.len());
        encoded.extend_from_slice(&MARKER_VERSION.to_be_bytes());
        encoded.extend_from_slice(&(body.len() as u32).to_be_bytes());
        encoded.extend_from_slice(&body);
        encoded.extend_from_slice(&checksum);
        for slot in 0..self.limits.emergency_slots {
            let path = self.emergency_dir.join(format!("slot-{slot:02}.marker"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(mut file) => {
                    file.write_all(&encoded).map_err(map_write_error)?;
                    file.sync_all().map_err(map_write_error)?;
                    File::open(&self.emergency_dir)
                        .and_then(|dir| dir.sync_all())
                        .map_err(map_io)?;
                    return Ok(path);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(map_write_error(error)),
            }
        }
        Err(SpoolError::EmergencyExhausted)
    }

    pub fn acknowledge_gap_marker(&self, marker_id: &str) -> Result<bool, SpoolError> {
        if let Some(handle) = self
            .pending_gap_marker_handles(self.limits.emergency_slots as usize)?
            .into_iter()
            .find(|handle| handle.marker.marker_id == marker_id)
        {
            self.acknowledge_gap_marker_handle(handle)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn pending_gap_marker_handles(
        &self,
        limit: usize,
    ) -> Result<Vec<PendingGapMarker>, SpoolError> {
        if limit == 0 || limit > self.limits.emergency_slots as usize {
            return Err(SpoolError::InvalidConfiguration);
        }
        self.validate_directories()?;
        let directory_lock = File::open(&self.emergency_dir).map_err(map_io)?;
        FileExt::lock_shared(&directory_lock).map_err(map_io)?;
        let mut handles = Vec::new();
        for slot in 0..self.limits.emergency_slots {
            if handles.len() == limit {
                break;
            }
            let path = self.emergency_dir.join(format!("slot-{slot:02}.marker"));
            let mut file = match File::open(&path) {
                Ok(value) => value,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(map_io(error)),
            };
            validate_owned_file(&path, &file)?;
            let metadata = file.metadata().map_err(map_io)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(map_io)?;
            handles.push(PendingGapMarker {
                marker: decode_marker(&bytes)?,
                path,
                file,
                device: metadata.dev(),
                inode: metadata.ino(),
                length: metadata.len(),
            });
        }
        Ok(handles)
    }

    pub fn acknowledge_gap_marker_handle(
        &self,
        handle: PendingGapMarker,
    ) -> Result<(), SpoolError> {
        self.acknowledge_gap_marker_inner(handle, false)
    }

    pub fn try_acknowledge_gap_marker_handle(
        &self,
        handle: PendingGapMarker,
    ) -> Result<(), SpoolError> {
        self.acknowledge_gap_marker_inner(handle, true)
    }

    fn acknowledge_gap_marker_inner(
        &self,
        mut handle: PendingGapMarker,
        nonblocking: bool,
    ) -> Result<(), SpoolError> {
        let directory_lock = File::open(&self.emergency_dir).map_err(map_io)?;
        if nonblocking {
            FileExt::try_lock_exclusive(&directory_lock).map_err(map_busy)?;
        } else {
            FileExt::lock_exclusive(&directory_lock).map_err(map_io)?;
        }
        validate_ack_identity(
            &handle.path,
            &handle.file,
            handle.device,
            handle.inode,
            handle.length,
        )?;
        handle.file.seek(SeekFrom::Start(0)).map_err(map_io)?;
        let mut bytes = Vec::new();
        handle.file.read_to_end(&mut bytes).map_err(map_io)?;
        if decode_marker(&bytes)? != handle.marker {
            return Err(SpoolError::IdentityChanged);
        }
        fs::remove_file(&handle.path).map_err(map_io)?;
        File::open(&self.emergency_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(map_io)
    }

    pub fn pending_quarantine(&self, limit: usize) -> Result<Vec<PendingQuarantine>, SpoolError> {
        self.pending_quarantine_from(limit, 0)
    }

    fn backup_quarantine(&self, limit: usize) -> Result<Vec<PendingQuarantine>, SpoolError> {
        if limit == 0 {
            return Err(SpoolError::InvalidConfiguration);
        }
        self.validate_directories()?;
        let directory_lock = File::open(&self.quarantine_dir).map_err(map_io)?;
        FileExt::lock_shared(&directory_lock).map_err(map_io)?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.quarantine_dir).map_err(map_io)? {
            if paths.len() == limit {
                return Err(SpoolError::ResourceExhausted);
            }
            paths.push(entry.map_err(map_io)?.path());
        }
        paths.sort();
        let mut handles = Vec::with_capacity(paths.len());
        for path in paths {
            if path.extension().is_none_or(|value| value != "spool") {
                return Err(SpoolError::Corrupt);
            }
            let mut file = File::open(&path).map_err(map_io)?;
            validate_owned_file(&path, &file)?;
            let metadata = file.metadata().map_err(map_io)?;
            if metadata.len() == 0 || metadata.len() > self.limits.high_watermark_bytes {
                return Err(SpoolError::ResourceExhausted);
            }
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(map_io)?;
            handles.push(PendingQuarantine {
                path,
                file,
                device: metadata.dev(),
                inode: metadata.ino(),
                length: metadata.len(),
                fingerprint: hex_digest(&bytes),
            });
        }
        Ok(handles)
    }

    pub fn pending_quarantine_from(
        &self,
        limit: usize,
        stable_start: u64,
    ) -> Result<Vec<PendingQuarantine>, SpoolError> {
        if limit == 0 || limit > 64 {
            return Err(SpoolError::InvalidConfiguration);
        }
        self.validate_directories()?;
        let directory_lock = File::open(&self.quarantine_dir).map_err(map_io)?;
        FileExt::lock_shared(&directory_lock).map_err(map_io)?;
        let mut paths = fs::read_dir(&self.quarantine_dir)
            .map_err(map_io)?
            .map(|entry| entry.map(|value| value.path()).map_err(map_io))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort();
        if !paths.is_empty() {
            let path_count = u64::try_from(paths.len()).map_err(|_| SpoolError::Corrupt)?;
            let start =
                usize::try_from(stable_start % path_count).map_err(|_| SpoolError::Corrupt)?;
            paths.rotate_left(start);
        }
        paths.truncate(limit);
        drop(directory_lock);
        let mut handles = Vec::new();
        for path in paths {
            if path.extension().is_none_or(|value| value != "spool") {
                return Err(SpoolError::Corrupt);
            }
            let file = File::open(&path).map_err(map_io)?;
            validate_owned_file(&path, &file)?;
            let metadata = file.metadata().map_err(map_io)?;
            let bytes = read_owned_file_exact(&path, &metadata, self.limits.high_watermark_bytes)?;
            let fingerprint = hex_digest(&bytes);
            handles.push(PendingQuarantine {
                path,
                file,
                device: metadata.dev(),
                inode: metadata.ino(),
                length: metadata.len(),
                fingerprint,
            });
        }
        Ok(handles)
    }

    /// Locate only the claimed artifact; unrelated quarantine bodies are not
    /// read or hashed during claim/replay.
    pub fn quarantine_by_identity(
        &self,
        device: u64,
        inode: u64,
        length: u64,
    ) -> Result<Option<PendingQuarantine>, SpoolError> {
        self.validate_directories()?;
        let directory = File::open(&self.quarantine_dir).map_err(map_io)?;
        FileExt::try_lock_shared(&directory).map_err(map_busy)?;
        for entry in fs::read_dir(&self.quarantine_dir).map_err(map_io)? {
            let path = entry.map_err(map_io)?.path();
            let metadata = fs::symlink_metadata(&path).map_err(map_io)?;
            validate_owned_file_metadata(&metadata)?;
            if (metadata.dev(), metadata.ino(), metadata.len()) != (device, inode, length) {
                continue;
            }
            let mut file = File::open(&path).map_err(map_io)?;
            validate_owned_file(&path, &file)?;
            drop(directory);
            let bytes = read_owned_file_exact(&path, &metadata, self.limits.high_watermark_bytes)?;
            file.seek(SeekFrom::Start(0)).map_err(map_io)?;
            return Ok(Some(PendingQuarantine {
                path,
                file,
                device,
                inode,
                length,
                fingerprint: hex_digest(&bytes),
            }));
        }
        Ok(None)
    }

    /// Anonymous write/fsync probe: no named control file or crash residue.
    pub fn probe_recovery_write(&self) -> Result<(), SpoolError> {
        self.validate_directories()?;
        let directory = File::open(&self.main_dir).map_err(map_io)?;
        let fd = rustix::fs::openat(
            &directory,
            ".",
            rustix::fs::OFlags::TMPFILE | rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .map_err(|error| map_io(error.into()))?;
        let mut file = File::from(fd);
        file.write_all(&[0]).map_err(map_write_error)?;
        file.sync_all().map_err(map_write_error)
    }

    pub fn acknowledge_quarantine(&self, mut handle: PendingQuarantine) -> Result<(), SpoolError> {
        let directory_lock = File::open(&self.quarantine_dir).map_err(map_io)?;
        FileExt::lock_exclusive(&directory_lock).map_err(map_io)?;
        validate_ack_identity(
            &handle.path,
            &handle.file,
            handle.device,
            handle.inode,
            handle.length,
        )?;
        handle.file.seek(SeekFrom::Start(0)).map_err(map_io)?;
        let mut bytes = Vec::new();
        handle.file.read_to_end(&mut bytes).map_err(map_io)?;
        if hex_digest(&bytes) != handle.fingerprint {
            return Err(SpoolError::IdentityChanged);
        }
        fs::remove_file(&handle.path).map_err(map_io)?;
        File::open(&self.quarantine_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(map_io)
    }

    pub fn pending_gap_markers(&self) -> Result<Vec<CaptureGapMarker>, SpoolError> {
        let mut markers = Vec::new();
        for slot in 0..self.limits.emergency_slots {
            let path = self.emergency_dir.join(format!("slot-{slot:02}.marker"));
            match fs::read(path) {
                Ok(bytes) => markers.push(decode_marker(&bytes)?),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(map_io(error)),
            }
        }
        Ok(markers)
    }

    pub fn below_low_watermark(&self) -> Result<bool, SpoolError> {
        let usage = self.main_usage()?;
        let active_exists = owned_file_exists(&self.active_path())?;
        Ok(usage.bytes <= self.limits.low_watermark_bytes
            && (active_exists || usage.files < u64::from(self.limits.max_main_files))
            && self.pending_gap_markers()?.is_empty()
            && self.quarantine_evidence()?.is_empty())
    }

    /// Metadata-only optional-work gate. Until ingress validates a pending
    /// ordinary carrier, its frame health is unknown. Reserved work is separate.
    pub fn has_ordinary_backlog(&self) -> Result<bool, SpoolError> {
        self.validate_directories()?;
        for entry in fs::read_dir(&self.main_dir).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(map_io)?;
            validate_owned_file_metadata(&metadata)?;
            if !entry
                .file_name()
                .to_string_lossy()
                .starts_with(ISOLATED_PREFIX)
                && metadata.len() != 0
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn quarantine(&self, source: &Path) -> Result<PathBuf, SpoolError> {
        let destination = unique_path(&self.quarantine_dir, "corrupt", ".spool")?;
        fs::rename(source, &destination).map_err(map_io)?;
        // Persist the recovery carrier's destination before its old directory.
        File::open(&self.quarantine_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(map_io)?;
        File::open(&self.main_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(map_io)?;
        Ok(destination)
    }

    fn validate_directories(&self) -> Result<(), SpoolError> {
        for path in [
            &self.root,
            &self.main_dir,
            &self.emergency_dir,
            &self.quarantine_dir,
        ] {
            validate_directory(path)?;
        }
        Ok(())
    }

    fn main_usage(&self) -> Result<Usage, SpoolError> {
        let mut usage = Usage::default();
        for entry in fs::read_dir(&self.main_dir).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(map_io)?;
            validate_owned_file_metadata(&metadata)?;
            usage.files += 1;
            usage.bytes = usage.bytes.saturating_add(metadata.len());
        }
        Ok(usage)
    }

    fn quarantine_evidence(&self) -> Result<Vec<GapEvidence>, SpoolError> {
        let mut gaps = Vec::new();
        for entry in fs::read_dir(&self.quarantine_dir).map_err(map_io)? {
            let entry = entry.map_err(map_io)?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).map_err(map_io)?;
            validate_owned_file_metadata(&metadata)?;
            if path.extension().is_none_or(|value| value != "spool") {
                return Err(SpoolError::Corrupt);
            }
            let file = File::open(&path).map_err(map_io)?;
            validate_owned_file(&path, &file)?;
            gaps.push(GapEvidence {
                quarantined_file: path,
                reason: GapReason::CorruptSegment,
            });
        }
        gaps.sort_by(|left, right| left.quarantined_file.cmp(&right.quarantined_file));
        Ok(gaps)
    }
}

pub fn verify_backup_spool_file(
    path: &Path,
    kind: SpoolBackupFileKind,
    max_bytes: u64,
) -> Result<SpoolBackupSemantic, SpoolError> {
    let metadata = fs::symlink_metadata(path).map_err(map_io)?;
    if metadata.len() == 0 || metadata.len() > max_bytes {
        return Err(SpoolError::ResourceExhausted);
    }
    let bytes = read_owned_file_exact(path, &metadata, max_bytes)?;
    let mut cas_refs = BTreeSet::new();
    let mut source_watermarks: BTreeMap<(SourceInstanceId, SourceRevision), u64> = BTreeMap::new();
    let mut spool_generations = BTreeSet::new();
    let frame_count = match kind {
        SpoolBackupFileKind::Normal | SpoolBackupFileKind::Isolated => {
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(SpoolError::Corrupt)?;
            if path.extension().is_none_or(|value| value != "sealed")
                || (kind == SpoolBackupFileKind::Isolated) != name.starts_with(ISOLATED_PREFIX)
            {
                return Err(SpoolError::Corrupt);
            }
            let scan = scan_frames(&bytes)?;
            if scan.incomplete_tail
                || scan.complete_length != metadata.len()
                || scan.frames.is_empty()
            {
                return Err(SpoolError::Corrupt);
            }
            for frame in &scan.frames {
                let (body, _) = decode_validated_record_body(&frame.record)?;
                cas_refs.insert(body.cas_ref.clone());
                source_watermarks
                    .entry((body.source_instance_id, body.source_revision))
                    .and_modify(|sequence| *sequence = (*sequence).max(body.source_sequence))
                    .or_insert(body.source_sequence);
                spool_generations.insert(frame.record.spool_generation);
            }
            u32::try_from(scan.frames.len()).map_err(|_| SpoolError::ResourceExhausted)?
        }
        SpoolBackupFileKind::EmergencyGap => {
            if path.extension().is_none_or(|value| value != "marker") {
                return Err(SpoolError::Corrupt);
            }
            decode_marker(&bytes)?;
            0
        }
        SpoolBackupFileKind::Quarantine => {
            if path.extension().is_none_or(|value| value != "spool") {
                return Err(SpoolError::Corrupt);
            }
            0
        }
    };
    Ok(SpoolBackupSemantic {
        frame_count,
        cas_refs,
        source_watermarks: source_watermarks
            .into_iter()
            .map(|((source_instance_id, source_revision), source_sequence)| {
                SpoolBackupSourceWatermark {
                    source_instance_id,
                    source_revision,
                    source_sequence,
                }
            })
            .collect(),
        spool_generations: spool_generations.into_iter().collect(),
    })
}

#[derive(Default)]
struct Usage {
    bytes: u64,
    files: u64,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SpoolError {
    #[error("spool is busy")]
    Busy,
    #[error("spool carrier was preserved for capture reconciliation")]
    RecoveryRequired,
    #[error("spool configuration is invalid")]
    InvalidConfiguration,
    #[error("spool frame failed validation")]
    Frame,
    #[error("spool is under pressure")]
    Pressure,
    #[error("spool is unavailable")]
    Unavailable,
    #[error("emergency control segment is exhausted")]
    EmergencyExhausted,
    #[error("spool resource limit was exceeded")]
    ResourceExhausted,
    #[error("spool segment acknowledgement is invalid")]
    InvalidAcknowledgement,
    #[error("spool segment identity changed during acknowledgement")]
    IdentityChanged,
    #[error("spool contains duplicate record IDs")]
    DuplicateRecord,
    #[error("spool path has an invalid type")]
    InvalidType,
    #[error("spool path has the wrong owner")]
    WrongOwner,
    #[error("spool path permissions are invalid")]
    InvalidPermissions,
    #[error("spool is corrupt")]
    Corrupt,
    #[error("spool serialization failed")]
    Serialization,
    #[error("spool operation failed")]
    Io,
}

impl From<SpoolFrameError> for SpoolError {
    fn from(value: SpoolFrameError) -> Self {
        match value {
            SpoolFrameError::Oversize => Self::ResourceExhausted,
            SpoolFrameError::Corrupt => Self::Corrupt,
            SpoolFrameError::Invalid
            | SpoolFrameError::Serialization
            | SpoolFrameError::LegacyUnsupported => Self::Frame,
        }
    }
}

fn ensure_directory(path: &Path) -> Result<(), SpoolError> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_directory(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.mode(0o700).create(path).map_err(map_io)?;
            validate_directory(path)
        }
        Err(error) => Err(map_io(error)),
    }
}

fn validate_directory(path: &Path) -> Result<(), SpoolError> {
    let metadata = fs::symlink_metadata(path).map_err(map_io)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SpoolError::InvalidType);
    }
    if metadata.uid() != current_uid()? {
        return Err(SpoolError::WrongOwner);
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(SpoolError::InvalidPermissions);
    }
    Ok(())
}

fn validate_owned_file(path: &Path, file: &File) -> Result<(), SpoolError> {
    let before = fs::symlink_metadata(path).map_err(map_io)?;
    let opened = file.metadata().map_err(map_io)?;
    validate_owned_file_metadata(&before)?;
    validate_owned_file_metadata(&opened)?;
    if before.dev() != opened.dev() || before.ino() != opened.ino() {
        return Err(SpoolError::Corrupt);
    }
    Ok(())
}

fn validate_owned_file_metadata(metadata: &fs::Metadata) -> Result<(), SpoolError> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(SpoolError::InvalidType);
    }
    if metadata.uid() != current_uid()? {
        return Err(SpoolError::WrongOwner);
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(SpoolError::InvalidPermissions);
    }
    Ok(())
}

fn validate_ack_identity(
    path: &Path,
    file: &File,
    device: u64,
    inode: u64,
    length: u64,
) -> Result<(), SpoolError> {
    let path_metadata = fs::symlink_metadata(path).map_err(map_io)?;
    let opened = file.metadata().map_err(map_io)?;
    validate_owned_file_metadata(&path_metadata)?;
    validate_owned_file_metadata(&opened)?;
    if path_metadata.dev() != device
        || path_metadata.ino() != inode
        || path_metadata.len() != length
        || opened.dev() != device
        || opened.ino() != inode
        || opened.len() != length
    {
        return Err(SpoolError::IdentityChanged);
    }
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn owned_file_exists(path: &Path) -> Result<bool, SpoolError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_owned_file_metadata(&metadata)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(map_io(error)),
    }
}

fn read_owned_file(path: &Path) -> Result<Vec<u8>, SpoolError> {
    let mut file = File::open(path).map_err(map_io)?;
    validate_owned_file(path, &file)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(map_io)?;
    Ok(bytes)
}

fn read_owned_file_exact(
    path: &Path,
    expected: &fs::Metadata,
    remaining: u64,
) -> Result<Vec<u8>, SpoolError> {
    validate_owned_file_metadata(expected)?;
    let expected_length = expected.len();
    if expected_length > remaining {
        return Err(SpoolError::ResourceExhausted);
    }
    let mut file = File::open(path).map_err(map_io)?;
    validate_ack_identity(path, &file, expected.dev(), expected.ino(), expected_length)?;
    let read_limit = expected_length.saturating_add(1).min(remaining);
    let capacity = usize::try_from(expected_length.min(read_limit))
        .map_err(|_| SpoolError::ResourceExhausted)?;
    let mut bytes = Vec::with_capacity(capacity);
    (&mut file)
        .take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(map_io)?;
    if u64::try_from(bytes.len()).map_err(|_| SpoolError::ResourceExhausted)? != expected_length {
        return Err(SpoolError::Corrupt);
    }
    validate_ack_identity(path, &file, expected.dev(), expected.ino(), expected_length)?;
    Ok(bytes)
}

fn backup_relative_path(root: &Path, path: &Path) -> Result<PathBuf, SpoolError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| SpoolError::InvalidConfiguration)?;
    if relative.as_os_str().is_empty()
        || relative.components().any(|component| {
            !matches!(component, std::path::Component::Normal(value) if !value.is_empty())
        })
    {
        return Err(SpoolError::InvalidConfiguration);
    }
    Ok(relative.to_owned())
}

fn backup_file(
    root: &Path,
    path: &Path,
    file: &File,
    kind: SpoolBackupFileKind,
    frame_count: u32,
) -> Result<SpoolBackupFile, SpoolError> {
    let opened = file.metadata().map_err(map_io)?;
    validate_ack_identity(path, file, opened.dev(), opened.ino(), opened.len())?;
    let current = fs::symlink_metadata(path).map_err(map_io)?;
    if current.mtime() != opened.mtime()
        || current.mtime_nsec() != opened.mtime_nsec()
        || current.ctime() != opened.ctime()
        || current.ctime_nsec() != opened.ctime_nsec()
    {
        return Err(SpoolError::IdentityChanged);
    }
    Ok(SpoolBackupFile {
        relative_path: backup_relative_path(root, path)?,
        kind,
        device: opened.dev(),
        inode: opened.ino(),
        length: opened.len(),
        modified_seconds: opened.mtime(),
        modified_nanoseconds: opened.mtime_nsec(),
        changed_seconds: opened.ctime(),
        changed_nanoseconds: opened.ctime_nsec(),
        frame_count,
    })
}

fn backup_directory(root: &Path, path: &Path) -> Result<SpoolBackupDirectory, SpoolError> {
    let metadata = fs::symlink_metadata(path).map_err(map_io)?;
    validate_directory(path)?;
    Ok(SpoolBackupDirectory {
        relative_path: backup_relative_path(root, path)?,
        device: metadata.dev(),
        inode: metadata.ino(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    })
}

fn validate_marker(marker: &CaptureGapMarker) -> Result<(), SpoolError> {
    if marker.marker_id.is_empty()
        || marker.source_ref.is_empty()
        || marker.session_ref.is_empty()
        || marker.redacted_fingerprint.len() != 64
        || !marker
            .redacted_fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(SpoolError::Frame);
    }
    Ok(())
}

fn decode_marker(bytes: &[u8]) -> Result<CaptureGapMarker, SpoolError> {
    if bytes.len() < 2 + 4 + 32 || u16::from_be_bytes([bytes[0], bytes[1]]) != MARKER_VERSION {
        return Err(SpoolError::Corrupt);
    }
    let length =
        u32::from_be_bytes(bytes[2..6].try_into().map_err(|_| SpoolError::Corrupt)?) as usize;
    if bytes.len() != 6 + length + 32 {
        return Err(SpoolError::Corrupt);
    }
    let body = &bytes[6..6 + length];
    let mut digest = Sha256::new();
    digest.update(b"evertrace.capture.gap.v1");
    digest.update(body);
    if &bytes[6 + length..] != digest.finalize().as_slice() {
        return Err(SpoolError::Corrupt);
    }
    let marker = decode_marker_body(body)?;
    validate_marker(&marker)?;
    Ok(marker)
}

fn encode_marker_body(marker: &CaptureGapMarker) -> Result<Vec<u8>, SpoolError> {
    let mut body = Vec::new();
    put_marker_string(&mut body, &marker.marker_id)?;
    put_marker_string(&mut body, &marker.source_ref)?;
    put_marker_string(&mut body, &marker.session_ref)?;
    put_optional_marker_string(&mut body, marker.turn_ref.as_deref())?;
    put_optional_marker_string(&mut body, marker.tool_ref.as_deref())?;
    body.push(match marker.failure_reason {
        GapReason::MainPressure => 0,
        GapReason::MainUnavailable => 1,
        GapReason::CorruptSegment => 2,
        GapReason::RecoveryUnavailable => 3,
    });
    body.extend_from_slice(marker.redacted_fingerprint.as_bytes());
    body.extend_from_slice(&marker.attempted_bytes.to_be_bytes());
    body.extend_from_slice(&marker.last_durable_watermark.to_be_bytes());
    Ok(body)
}

fn decode_marker_body(body: &[u8]) -> Result<CaptureGapMarker, SpoolError> {
    let mut cursor = MarkerCursor { remaining: body };
    let marker_id = cursor.string()?;
    let source_ref = cursor.string()?;
    let session_ref = cursor.string()?;
    let turn_ref = cursor.optional_string()?;
    let tool_ref = cursor.optional_string()?;
    let failure_reason = match cursor.byte()? {
        0 => GapReason::MainPressure,
        1 => GapReason::MainUnavailable,
        2 => GapReason::CorruptSegment,
        3 => GapReason::RecoveryUnavailable,
        _ => return Err(SpoolError::Corrupt),
    };
    let redacted_fingerprint = std::str::from_utf8(cursor.take(64)?)
        .map_err(|_| SpoolError::Corrupt)?
        .to_owned();
    let attempted_bytes = cursor.u64()?;
    let last_durable_watermark = cursor.u64()?;
    if !cursor.remaining.is_empty() {
        return Err(SpoolError::Corrupt);
    }
    Ok(CaptureGapMarker {
        marker_id,
        source_ref,
        session_ref,
        turn_ref,
        tool_ref,
        failure_reason,
        redacted_fingerprint,
        attempted_bytes,
        last_durable_watermark,
    })
}

fn put_marker_string(output: &mut Vec<u8>, value: &str) -> Result<(), SpoolError> {
    let length = u16::try_from(value.len()).map_err(|_| SpoolError::Serialization)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn put_optional_marker_string(output: &mut Vec<u8>, value: Option<&str>) -> Result<(), SpoolError> {
    match value {
        Some(value) => {
            output.push(1);
            put_marker_string(output, value)
        }
        None => {
            output.push(0);
            Ok(())
        }
    }
}

struct MarkerCursor<'a> {
    remaining: &'a [u8],
}

impl<'a> MarkerCursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], SpoolError> {
        if self.remaining.len() < length {
            return Err(SpoolError::Corrupt);
        }
        let (value, rest) = self.remaining.split_at(length);
        self.remaining = rest;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u8, SpoolError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, SpoolError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| SpoolError::Corrupt)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, SpoolError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| SpoolError::Corrupt)?,
        ))
    }

    fn string(&mut self) -> Result<String, SpoolError> {
        let length = self.u16()? as usize;
        std::str::from_utf8(self.take(length)?)
            .map(str::to_owned)
            .map_err(|_| SpoolError::Corrupt)
    }

    fn optional_string(&mut self) -> Result<Option<String>, SpoolError> {
        match self.byte()? {
            0 => Ok(None),
            1 => self.string().map(Some),
            _ => Err(SpoolError::Corrupt),
        }
    }
}

fn unique_path(directory: &Path, stem: &str, suffix: &str) -> Result<PathBuf, SpoolError> {
    for index in 0..1024_u32 {
        let path = directory.join(format!("{stem}-{index:04}{suffix}"));
        if !path.exists() {
            return Ok(path);
        }
    }
    Err(SpoolError::ResourceExhausted)
}

fn current_uid() -> Result<u32, SpoolError> {
    fs::metadata("/proc/self")
        .map(|value| value.uid())
        .map_err(map_io)
}

fn map_write_error(error: io::Error) -> SpoolError {
    if matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    ) {
        SpoolError::Unavailable
    } else {
        map_io(error)
    }
}

fn map_io(_: io::Error) -> SpoolError {
    SpoolError::Io
}

fn validate_active_file(path: &Path, file: &mut File, max_bytes: u64) -> Result<(), SpoolError> {
    let before = file.metadata().map_err(map_io)?;
    if before.len() > max_bytes {
        return Err(SpoolError::ResourceExhausted);
    }
    file.seek(SeekFrom::Start(0)).map_err(map_io)?;
    let mut remaining = before.len();
    let mut pending = Vec::new();
    let mut buffer = [0; 64 * 1024];
    while remaining != 0 {
        let length = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| SpoolError::ResourceExhausted)?;
        file.read_exact(&mut buffer[..length]).map_err(map_io)?;
        pending.extend_from_slice(&buffer[..length]);
        let scan = scan_frames(&pending)?;
        pending.drain(
            ..usize::try_from(scan.complete_length).map_err(|_| SpoolError::ResourceExhausted)?,
        );
        if pending.len() > 8 * 1024 * 1024 {
            return Err(SpoolError::ResourceExhausted);
        }
        remaining -= length as u64;
    }
    if !pending.is_empty() {
        return Err(SpoolError::Corrupt);
    }
    if segment_identity(&file.metadata().map_err(map_io)?) != segment_identity(&before)
        || segment_identity(&fs::symlink_metadata(path).map_err(map_io)?)
            != segment_identity(&before)
    {
        return Err(SpoolError::IdentityChanged);
    }
    Ok(())
}

fn map_busy(error: io::Error) -> SpoolError {
    if error.kind() == io::ErrorKind::WouldBlock {
        SpoolError::Busy
    } else {
        map_io(error)
    }
}

fn segment_identity(value: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        value.dev(),
        value.ino(),
        value.len(),
        value.mtime(),
        value.mtime_nsec(),
        value.ctime(),
        value.ctime_nsec(),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_TEST_ROOT: AtomicU64 = AtomicU64::new(0);

    fn test_root() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "evertrace-spool-exact-reader-{}-{}",
            std::process::id(),
            NEXT_TEST_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut builder = DirBuilder::new();
        builder.mode(0o700).create(&root).unwrap();
        root
    }

    fn write_owned(path: &Path, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn exact_reader_rejects_growth_and_path_identity_replacement() {
        let root = test_root();
        let path = root.join("segment.sealed");
        write_owned(&path, b"abc");
        let expected = fs::symlink_metadata(&path).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"d")
            .unwrap();
        assert!(matches!(
            read_owned_file_exact(&path, &expected, 4),
            Err(SpoolError::Corrupt | SpoolError::IdentityChanged)
        ));

        fs::remove_file(&path).unwrap();
        write_owned(&path, b"abc");
        let expected = fs::symlink_metadata(&path).unwrap();
        fs::rename(&path, root.join("displaced.sealed")).unwrap();
        write_owned(&path, b"abc");
        assert_eq!(
            read_owned_file_exact(&path, &expected, 4),
            Err(SpoolError::IdentityChanged)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
