"""Reference-aware, resumable cleanup of certificate lineages.

This module backs ``certbot delete --cert-name NAME`` and the local cleanup
performed after ``certbot revoke --cert-name NAME --delete-after-revoke``.

The historical implementation removed ``renewal/NAME.conf``, unlinked the
four paths recorded in it and recursively deleted the lineage's archive
directory without checking whether another renewal configuration still used
the same material.  Two lineages can share an archive directory (or even the
same archive files through differently spelled links), so that could leave
the other lineage with dangling paths.  The revoke path additionally refused
to delete anything whenever an overlapping archive directory was detected,
leaving the revoked renewal configuration behind.

The cleanup implemented here:

* validates every renewal configuration that is currently present before
  touching anything (an unreadable/unparseable config or a missing one of the
  four file references aborts the command with a non-zero exit and leaves
  the tree untouched);
* computes references by following the same symlink chains Certbot itself
  reads through, normalizing different spellings (relative targets, ``..``
  components and symlinked parent directories);
* removes only NAME's own four live path entries, keeping any entry another
  configuration's reads traverse;
* removes NAME's archive directory only when none of its paths is still used
  by another configuration and no other configuration declares that archive
  directory; in that case the whole archive is kept;
* records an on-disk cleanup state marker (``<config_dir>/cleanup/NAME.json``)
  before the first filesystem mutation.  The marker is the
  ``Cleanup Pending: NAME`` status shown by ``certbot certificates`` and makes
  a later ``certbot delete --cert-name NAME`` finish an interrupted cleanup
  without contacting a CA;
* serializes concurrent cleanups with a lock so their result is equivalent to
  running them one after another.
"""
import contextlib
import datetime
import hashlib
import json
import logging
import shutil
import time
from typing import Dict
from typing import List
from typing import Optional
from typing import Set

import configobj

from certbot import configuration
from certbot import errors
from certbot import util
from certbot._internal import constants
from certbot._internal import lock as lock_mod
from certbot._internal import storage
from certbot.compat import filesystem
from certbot.compat import os

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

#: Directory (below the Certbot config directory) holding cleanup markers.
CLEANUP_DIRNAME = "cleanup"

#: Persistent lock file serializing cleanup operations (never deleted).
LOCK_FILENAME = ".cleanup.lock"

#: Suffix of cleanup marker files.
MARKER_SUFFIX = ".json"

#: Label prefix used by ``certbot certificates`` for pending cleanups.
PENDING_LABEL_PREFIX = "Cleanup Pending:"

#: Marker format version.
STATE_VERSION = 1

#: Maximum time (seconds) to wait for another cleanup process to finish
#: when the platform has no blocking flock (Windows fallback).
LOCK_ACQUIRE_TIMEOUT = 120.0

#: Poll interval (seconds) while waiting for the fallback lock.
LOCK_POLL_INTERVAL = 0.1


class CleanupConflict(errors.Error):
    """Raised when a pending cleanup conflicts with current on-disk state.

    This is used when the named renewal configuration was recreated (or
    modified) after an interrupted cleanup started.  The new configuration
    and the material it references must be preserved.
    """


def cleanup_dir(config: configuration.NamespaceConfig) -> str:
    """Return the directory holding cleanup markers for ``config``."""
    return os.path.join(config.config_dir, CLEANUP_DIRNAME)


def marker_path(config: configuration.NamespaceConfig, certname: str) -> str:
    """Return the path of the cleanup marker for ``certname``."""
    return os.path.join(cleanup_dir(config), f"{certname}{MARKER_SUFFIX}")


def pending_label(certname: str) -> str:
    """Return the human-readable pending label for ``certname``."""
    return f"{PENDING_LABEL_PREFIX} {certname}"


def list_pending_certnames(config: configuration.NamespaceConfig) -> List[str]:
    """List certificate names with an unfinished cleanup marker.

    Marker files are named ``<certname>.json``.  The list is sorted so output
    and tests are deterministic.
    """
    directory = cleanup_dir(config)
    try:
        entries = os.listdir(directory)
    except OSError:
        return []
    names = [entry[:-len(MARKER_SUFFIX)]
             for entry in entries if entry.endswith(MARKER_SUFFIX)]
    names.sort()
    return names


def is_cleanup_pending(config: configuration.NamespaceConfig, certname: str) -> bool:
    """Return whether an unfinished cleanup marker exists for ``certname``."""
    return os.path.exists(marker_path(config, certname))


def ensure_cleanup_not_pending(config: configuration.NamespaceConfig,
                               certname: str) -> None:
    """Raise :class:`errors.Error` if cleanup for ``certname`` is unfinished.

    Called by ``certbot renew --cert-name NAME`` before any ACME contact so a
    certificate whose local cleanup has not finished cannot be renewed.
    """
    if is_cleanup_pending(config, certname):
        raise errors.Error(
            f"Cleanup for certificate {certname} is still pending "
            f"({pending_label(certname)}). Finish it by running "
            f"'certbot delete --cert-name {certname}' (it resumes the local "
            "cleanup without contacting the CA) or resolve the pending "
            "cleanup state before renewing.")


class _BlockingCleanupLock:
    """Process/thread-exclusive lock for cleanup operations.

    On POSIX a blocking ``flock`` on a persistent lock file is used.  The
    lock file and its directory are never removed, so waiters never race with
    directory deletion or with lock-file unlink/recreate cycles.  On Windows
    the existing :class:`certbot._internal.lock.LockFile` is used with a
    blocking retry loop.
    """

    def __init__(self, lock_path: str) -> None:
        self._lock_path = lock_path
        self._fd: Optional[int] = None
        self._fallback_lock: Optional[lock_mod.LockFile] = None

    def acquire(self) -> None:
        if fcntl is not None:
            self._fd = filesystem.open(
                self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            # Blocking exclusive lock; released automatically on process exit.
            fcntl.flock(self._fd, fcntl.LOCK_EX)
            return
        deadline = time.monotonic() + LOCK_ACQUIRE_TIMEOUT
        while self._fallback_lock is None:
            try:
                self._fallback_lock = lock_mod.LockFile(self._lock_path)
            except errors.LockError:
                if time.monotonic() >= deadline:
                    raise errors.LockError(
                        "Another Certbot cleanup is still running and the "
                        f"lock {self._lock_path} could not be acquired within "
                        f"{LOCK_ACQUIRE_TIMEOUT:.0f} seconds.")
                time.sleep(LOCK_POLL_INTERVAL)

    def release(self) -> None:
        if self._fallback_lock is not None:
            self._fallback_lock.release()
            self._fallback_lock = None
            return
        if self._fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            os.close(self._fd)
            self._fd = None


@contextlib.contextmanager
def _cleanup_lock(config: configuration.NamespaceConfig):
    """Serialize cleanup operations across processes and threads.

    The lock is held for the whole plan/apply/resume sequence so concurrent
    cleanups are executed in a total order; their combined result is
    equivalent to running the same cleanups one after another.
    """
    directory = cleanup_dir(config)
    util.make_or_verify_dir(directory, mode=constants.CONFIG_DIRS_MODE)
    cleanup_lock = _BlockingCleanupLock(
        os.path.join(directory, LOCK_FILENAME))
    cleanup_lock.acquire()
    try:
        yield cleanup_lock
    finally:
        cleanup_lock.release()


def _parse_renewal_config_strict(renewal_file: str) -> configobj.ConfigObj:
    """Parse a renewal configuration and require all four file references.

    :raises errors.CertStorageError: if the file cannot be parsed or is
        missing one of ``cert``, ``privkey``, ``chain`` or ``fullchain``.
    """
    try:
        renewal_config = configobj.ConfigObj(
            renewal_file, encoding="utf-8", default_encoding="utf-8")
    except configobj.ConfigObjError as exc:
        raise errors.CertStorageError(
            f"Could not parse renewal configuration {renewal_file}: {exc}")
    missing = [kind for kind in storage.ALL_FOUR
               if not renewal_config.get(kind)]
    if missing:
        raise errors.CertStorageError(
            f"Renewal configuration {renewal_file} is missing required file "
            f"reference(s): {', '.join(missing)}. Refusing to change any "
            "certificate files.")
    return renewal_config


def _normalized(path: str) -> str:
    """Normalize a path for identity comparison (collapses ``..``/slashes)."""
    return os.path.normpath(os.path.abspath(path))


def _resolution_trace(start_path: str) -> Set[str]:
    """Collect every normalized path involved in reading ``start_path``.

    The returned set contains, under both lexical and fully resolved
    spellings, the configured entry itself, every symlink followed while
    resolving it (including multi-link chains) and the final file.  This is
    what lets reference detection recognize paths written differently
    (relative symlink targets, ``..`` components, symlinked parent dirs).
    """
    trace: Set[str] = set()

    # Follow the final component (and any chain rooted at the configured
    # path) one symlink hop at a time.
    current = os.path.abspath(start_path)
    seen: Set[str] = set()
    while True:
        normalized = _normalized(current)
        if normalized in seen:
            logger.debug("Symlink loop while tracing %s", start_path)
            break
        seen.add(normalized)
        trace.add(normalized)
        try:
            trace.add(_normalized(filesystem.realpath(normalized)))
        except OSError:
            pass
        if not os.path.islink(normalized):
            break
        try:
            target = filesystem.readlink(normalized)
        except OSError:
            break
        if not os.path.isabs(target):
            target = os.path.join(os.path.dirname(normalized), target)
        current = target

    # Cover symlinked parent directories of the original spelling by adding
    # each prefix and its realpath.
    prefix = os.path.sep
    for component in os.path.abspath(start_path).split(os.path.sep)[1:]:
        prefix = os.path.join(prefix, component)
        trace.add(_normalized(prefix))
        try:
            trace.add(_normalized(filesystem.realpath(prefix)))
        except OSError:
            pass

    return trace


def _archive_identities(archive_dir: str) -> Set[str]:
    """Return normalized identity paths for an archive directory and entries."""
    identities: Set[str] = {_normalized(archive_dir)}
    try:
        identities.add(_normalized(filesystem.realpath(archive_dir)))
    except OSError:
        pass
    if not os.path.isdir(archive_dir):
        return identities
    for root, dirnames, filenames in os.walk(archive_dir):
        for entry_name in list(dirnames) + list(filenames):
            entry_path = os.path.join(root, entry_name)
            identities.add(_normalized(entry_path))
            try:
                identities.add(_normalized(filesystem.realpath(entry_path)))
            except OSError:
                pass
    return identities


def _config_archive_dir(renewal_config: Optional[configobj.ConfigObj],
                        config: configuration.NamespaceConfig,
                        certname: str) -> str:
    """Resolve the archive directory of a parsed renewal config.

    Uses the configured ``archive_dir`` when present and falls back to the
    default ``<config_dir>/archive/<certname>`` exactly like
    :func:`certbot._internal.storage.full_archive_path`.
    """
    return storage.full_archive_path(renewal_config, config, certname)


class _ReferencePlan:
    """Reference analysis result for one target lineage."""

    def __init__(self, target_paths: Dict[str, str], target_archive_dir: str,
                 protected_live_paths: Set[str], archive_still_referenced: bool,
                 referencing_files: List[str],
                 archive_referencing_files: List[str]) -> None:
        self.target_paths = target_paths
        self.target_archive_dir = target_archive_dir
        # Normalized paths of NAME's own four entries that another config's
        # reads traverse; those entries must not be unlinked.
        self.protected_live_paths = protected_live_paths
        # True when NAME's whole archive must be kept.
        self.archive_still_referenced = archive_still_referenced
        # Every valid renewal config inspected as a potential referrer.
        self.referencing_files = referencing_files
        # Configs that actually reference a path/identity of NAME's archive.
        self.archive_referencing_files = archive_referencing_files


def _analyze_references(config: configuration.NamespaceConfig,
                        certname: str,
                        target_conf_file: Optional[str],
                        target_paths: Dict[str, str],
                        target_archive_dir: str) -> _ReferencePlan:
    """Analyze all currently present *other* renewal configs.

    Every other renewal configuration is parsed strictly first; any failure
    raises and the caller must not mutate the filesystem.
    """
    target_conf_norm = _normalized(target_conf_file) if target_conf_file else None
    target_archive_identities = _archive_identities(target_archive_dir)
    other_traces: Set[str] = set()
    referencing_files: List[str] = []
    archive_referencing_files: List[str] = []

    for renewal_file in storage.renewal_conf_files(config):
        if target_conf_norm is not None and \
                _normalized(renewal_file) == target_conf_norm:
            continue
        renewal_config = _parse_renewal_config_strict(renewal_file)
        referencing_files.append(renewal_file)
        config_trace: Set[str] = set()
        for kind in storage.ALL_FOUR:
            trace = _resolution_trace(renewal_config[kind])
            config_trace.update(trace)
            other_traces.update(trace)
        other_archive = _config_archive_dir(
            renewal_config, config,
            storage.lineagename_for_filename(renewal_file))
        other_archive_identities = _archive_identities(other_archive)
        if target_archive_identities & config_trace or \
                target_archive_identities & other_archive_identities:
            archive_referencing_files.append(renewal_file)

    # Which of NAME's four configured entries are themselves traversed by
    # another configuration's reads (same path spelling or a link chain that
    # passes through the entry)?
    protected_live_paths: Set[str] = set()
    for kind in storage.ALL_FOUR:
        target_entry = _normalized(target_paths[kind])
        if target_entry in other_traces:
            protected_live_paths.add(target_entry)
            logger.info(
                "Live path %s (%s) is still used by another renewal "
                "configuration; keeping it.", target_paths[kind], kind)

    archive_still_referenced = bool(archive_referencing_files)
    if archive_still_referenced:
        logger.info(
            "Archive directory %s is still referenced by %s; keeping the "
            "entire archive.", target_archive_dir,
            ", ".join(archive_referencing_files))

    return _ReferencePlan(
        target_paths=dict(target_paths),
        target_archive_dir=target_archive_dir,
        protected_live_paths=protected_live_paths,
        archive_still_referenced=archive_still_referenced,
        referencing_files=referencing_files,
        archive_referencing_files=archive_referencing_files)


def _file_identity(path: str) -> Dict[str, int]:
    """Return a small stat identity used to detect config recreation."""
    # certbot.compat.os forbids os.stat for Windows security reasons; the
    # identity check only needs POSIX-style stat fields on the platform where
    # cleanup recovery runs.
    from os import stat as std_stat  # pylint: disable=os-module-forbidden
    stat_result = std_stat(path)
    return {
        "dev": stat_result.st_dev,
        "ino": stat_result.st_ino,
        "size": stat_result.st_size,
        "mtime_ns": stat_result.st_mtime_ns,
        "ctime_ns": stat_result.st_ctime_ns,
    }


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _write_marker(marker: str, state: Dict[str, object]) -> None:
    """Atomically write the cleanup marker JSON."""
    directory = os.path.dirname(marker)
    util.make_or_verify_dir(directory, mode=constants.CONFIG_DIRS_MODE)
    temporary = f"{marker}.tmp-{os.getpid()}"
    try:
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                # fsync is best effort; the atomic rename is the key guarantee.
                logger.debug("Unable to fsync cleanup marker %s", temporary,
                             exc_info=True)
        filesystem.replace(temporary, marker)
    finally:
        try:
            os.remove(temporary)
        except OSError:
            pass


def _read_marker(marker: str) -> Optional[Dict[str, object]]:
    try:
        with open(marker, "r", encoding="utf-8") as handle:
            state = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise errors.CertStorageError(
            f"Cleanup marker {marker} is unreadable ({exc}); refusing to guess "
            "which certificate material should be removed. Inspect or remove "
            "the marker and retry.")
    if not isinstance(state, dict) or state.get("certname") is None:
        raise errors.CertStorageError(
            f"Cleanup marker {marker} has an invalid format; refusing to "
            "continue automatically.")
    return state


def _build_initial_state(config: configuration.NamespaceConfig, certname: str,
                         renewal_file: str,
                         renewal_config: configobj.ConfigObj) -> Dict[str, object]:
    paths = {kind: str(renewal_config[kind]) for kind in storage.ALL_FOUR}
    archive_dir = _config_archive_dir(renewal_config, config, certname)
    return {
        "version": STATE_VERSION,
        "certname": certname,
        "renewal_file": renewal_file,
        "renewal_removed": False,
        "renewal_identity": _file_identity(renewal_file),
        "renewal_sha256": _sha256_file(renewal_file),
        "paths": paths,
        "archive_dir": archive_dir,
    }


def _verify_target_config_unchanged(state: Dict[str, object],
                                    renewal_file: str) -> None:
    """Ensure a still-present target config is the one cleanup started with.

    A changed/recreated configuration under the same name means the user (or
    another process) rebuilt NAME's lineage after the interruption; the new
    configuration and its material must be preserved.
    """
    certname = state.get("certname")
    if state.get("renewal_removed"):
        raise CleanupConflict(
            f"Renewal configuration {renewal_file} for {certname} exists again "
            "after its cleanup had started; it appears to have been "
            "recreated. Refusing to delete the new configuration or the "
            "certificate material it references. Complete the pending "
            f"cleanup with 'certbot delete --cert-name {certname}' only if "
            "this is the original lineage, otherwise remove the cleanup "
            "marker and keep the new configuration.")
    try:
        current_identity = _file_identity(renewal_file)
        current_sha = _sha256_file(renewal_file)
    except OSError as exc:
        raise errors.CertStorageError(
            f"Cannot stat renewal configuration {renewal_file}: {exc}")
    if current_identity != state.get("renewal_identity") or \
            current_sha != state.get("renewal_sha256"):
        raise CleanupConflict(
            f"Renewal configuration {renewal_file} for {certname} changed "
            "after cleanup began; refusing to continue the old cleanup so "
            "the new configuration and its material are preserved.")


def _remove_entry(path: str) -> None:
    """Remove a configured path entry (symlink or file); missing is OK."""
    try:
        os.remove(path)
        logger.info("Removed %s", path)
    except FileNotFoundError:
        logger.debug("%s already absent", path)
    except OSError as exc:
        raise errors.CertStorageError(
            f"Unable to remove certificate path {path}: {exc}") from exc


def _remove_live_directory_leftovers(target_paths: Dict[str, str]) -> None:
    """Remove certbot's README and now-empty live directories best effort."""
    live_directories = {os.path.dirname(path) for path in target_paths.values()
                        if path}
    for directory in live_directories:
        if not directory:
            continue
        readme = os.path.join(directory, storage.README)
        try:
            os.remove(readme)
            logger.debug("Removed %s", readme)
        except OSError:
            logger.debug("Unable to remove %s", readme, exc_info=True)
        try:
            os.rmdir(directory)  # only removes an empty directory
            logger.debug("Removed %s", directory)
        except OSError:
            logger.debug("Unable to remove %s; it may not be empty.", directory)


def _delete_archive(archive_dir: str) -> None:
    """Recursively remove the target archive; missing is fine."""
    if not os.path.exists(archive_dir) and not os.path.islink(archive_dir):
        logger.debug("Archive directory %s already absent", archive_dir)
        return
    try:
        shutil.rmtree(archive_dir)
        logger.info("Removed archive directory %s", archive_dir)
    except FileNotFoundError:
        logger.debug("Archive directory %s already absent", archive_dir)
    except OSError as exc:
        raise errors.CertStorageError(
            f"Unable to remove archive directory {archive_dir}: {exc}") from exc


def _perform_cleanup(config: configuration.NamespaceConfig, certname: str,
                     marker: str, state: Dict[str, object]) -> None:
    """Run (or resume) the concrete deletion steps.

    Reference analysis is redone against the configurations present at this
    moment, so a configuration that started referencing the pending material
    after an interruption causes that material to be retained.
    """
    renewal_file = str(state["renewal_file"])
    stored_paths = state.get("paths")
    if not isinstance(stored_paths, dict):
        raise errors.CertStorageError(
            f"Cleanup marker {marker} does not record the four file paths; "
            "refusing to continue.")
    target_paths = {kind: str(stored_paths[kind]) for kind in storage.ALL_FOUR}
    target_archive_dir = str(
        state.get("archive_dir")
        or _config_archive_dir(None, config, certname))

    target_conf_present = os.path.exists(renewal_file)
    if target_conf_present:
        # Raises CleanupConflict if the config was recreated/modified.
        _verify_target_config_unchanged(state, renewal_file)
        # Re-parse to be certain the four references are usable; the content
        # hash already matched, but this keeps error behavior uniform.
        target_config = _parse_renewal_config_strict(renewal_file)
        target_paths = {kind: str(target_config[kind])
                        for kind in storage.ALL_FOUR}
        target_archive_dir = _config_archive_dir(
            target_config, config, certname)
        plan = _analyze_references(config, certname, renewal_file,
                                   target_paths, target_archive_dir)
    else:
        # The original renewal config is already gone (crash after its removal
        # or a resumed run); the marker snapshot drives the remaining steps.
        plan = _analyze_references(config, certname, None,
                                   target_paths, target_archive_dir)

    # 1. Remove NAME's renewal configuration.
    if target_conf_present:
        _remove_entry(renewal_file)
        state["renewal_removed"] = True
        state["updated_at"] = _utc_now_iso()
        _write_marker(marker, state)
        logger.info("Removed %s", renewal_file)

    # 2. Remove NAME's four live path entries unless another config's reads
    #    traverse the exact entry.
    for kind in storage.ALL_FOUR:
        entry = target_paths[kind]
        if _normalized(entry) in plan.protected_live_paths:
            logger.info("Keeping shared live path %s (%s)", entry, kind)
            continue
        _remove_entry(entry)

    # 3. Best-effort README / empty live directory cleanup (preserves the
    #    historical behavior for the standard single live directory layout).
    _remove_live_directory_leftovers(target_paths)

    # 4. Remove NAME's archive only when nothing still references it.
    state["archive_retained"] = bool(plan.archive_still_referenced)
    state["archive_referencing_configs"] = plan.archive_referencing_files
    if plan.archive_still_referenced:
        logger.warning(
            "Keeping archive %s because it is still referenced by: %s",
            target_archive_dir,
            ", ".join(plan.archive_referencing_files))
    else:
        _delete_archive(target_archive_dir)

    # 5. Cleanup finished: drop the marker so certificates stops reporting
    #    the pending state and renew is no longer blocked.
    state["stage"] = "completed"
    _write_marker(marker, state)
    try:
        os.remove(marker)
        logger.info("Removed cleanup marker %s", marker)
    except FileNotFoundError:
        pass


def delete_certificate(config: configuration.NamespaceConfig,
                       certname: str) -> None:
    """Delete all local files owned by the lineage ``certname``.

    This is the reference-aware, crash-resumable replacement for the body of
    :func:`certbot._internal.storage.delete_files`.  It is safe to call
    repeatedly while a cleanup marker exists: a rerun finishes the previous
    cleanup and never contacts a CA.

    :raises errors.CertStorageError: if the target configuration is missing
        (and no pending marker exists), a remaining configuration is invalid,
        a conflict is detected, or a file cannot be removed.
    """
    if not certname:
        raise errors.Error("A certificate name is required for deletion.")

    marker = marker_path(config, certname)
    # The cleanup state directory and its persistent lock file are kept for
    # the lifetime of the config directory; only per-certname marker files
    # are removed when a cleanup completes.  Keeping the directory in place
    # prevents concurrent waiters from racing with its removal.
    with _cleanup_lock(config):
        state = _read_marker(marker)
        if state is None:
            # Fresh deletion: the renewal config must exist and be valid
            # before we create any cleanup state or modify anything.
            renewal_file = storage.renewal_file_for_certname(config, certname)
            renewal_config = _parse_renewal_config_strict(renewal_file)
            # Reference analysis up front as well, so an invalid *other*
            # configuration aborts before the marker is even created.
            target_paths = {kind: str(renewal_config[kind])
                            for kind in storage.ALL_FOUR}
            target_archive_dir = _config_archive_dir(
                renewal_config, config, certname)
            _analyze_references(config, certname, renewal_file,
                               target_paths, target_archive_dir)
            state = _build_initial_state(config, certname, renewal_file,
                                         renewal_config)
            state["created_at"] = _utc_now_iso()
            state["stage"] = "planned"
            _write_marker(marker, state)
        # Both fresh and resumed cleanups run the same idempotent steps.
        _perform_cleanup(config, certname, marker, state)
