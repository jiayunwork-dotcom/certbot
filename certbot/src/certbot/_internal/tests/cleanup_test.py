"""Tests for certbot._internal.cleanup (reference-aware, resumable deletion).

These tests use the repository's shipped archive fixture
(``certbot/tests/testdata/sample-archive``) and exercise both the
``storage.delete_files`` entry point used by ``certbot delete`` and the
``certbot revoke --delete-after-revoke`` wiring.
"""
# pylint: disable=protected-access
import io
import json
import os
import shutil
from unittest import mock

import configobj
import pytest

from certbot import errors
from certbot._internal import cert_manager
from certbot._internal import cleanup
from certbot._internal import renewal
from certbot._internal import storage
from certbot.compat import filesystem
from certbot.tests import util as test_util

SAMPLE_ARCHIVE = os.path.normpath(os.path.join(
    os.path.dirname(__file__), "..", "..", "tests", "testdata", "sample-archive"))

KINDS = storage.ALL_FOUR


def copy_sample_archive(archive_dir, version=1):
    """Copy the four sample archive files into ``archive_dir``."""
    filesystem.makedirs(archive_dir)
    for kind in KINDS:
        src = os.path.join(SAMPLE_ARCHIVE, f"{kind}{version}.pem")
        shutil.copy2(src, os.path.join(archive_dir, f"{kind}{version}.pem"))


class CleanupFixtureTest(test_util.ConfigTestCase):
    """Base class building realistic live/archive/renewal layouts."""

    def setUp(self):
        super().setUp()
        filesystem.makedirs(self.config.renewal_configs_dir)
        filesystem.makedirs(self.config.live_dir)
        filesystem.makedirs(self.config.default_archive_dir)

    def _conf_text(self, name, live_dir, archive_dir, *, write_archive_dir=True,
                   paths=None):
        lines = []
        for kind in KINDS:
            if paths and kind in paths:
                lines.append(f"{kind} = {paths[kind]}")
            else:
                lines.append(f"{kind} = {os.path.join(live_dir, kind + '.pem')}")
        if write_archive_dir:
            lines.append(f"archive_dir = {archive_dir}")
        lines.append("")
        lines.append("[renewalparams]")
        lines.append("server = https://example.invalid/directory")
        lines.append("authenticator = standalone")
        lines.append("")
        return "\n".join(lines)

    def build_lineage(self, name, *, archive_name=None, archive_dir=None,
                      shared_archive=None, write_archive_dir=True,
                      link_spelling="relative", conf_paths=None,
                      populate_archive=True):
        """Create ``renewal/<name>.conf``, ``live/<name>`` links and archive.

        ``shared_archive`` lets several lineages point at one archive
        directory name under ``config/archive``.  Returns a dict of paths.
        """
        archive_name = archive_name or shared_archive or name
        if archive_dir is None:
            archive_dir = os.path.join(self.config.default_archive_dir,
                                        archive_name)
        if populate_archive and not os.path.isdir(archive_dir):
            copy_sample_archive(archive_dir)

        live_dir = os.path.join(self.config.live_dir, name)
        filesystem.makedirs(live_dir)
        readme = os.path.join(live_dir, storage.README)
        if not os.path.exists(readme):
            with open(readme, "w", encoding="utf-8") as handle:
                handle.write("certbot live directory\n")

        for kind in KINDS:
            link = os.path.join(live_dir, kind + ".pem")
            if os.path.lexists(link):
                os.remove(link)
            if link_spelling == "relative":
                target = os.path.join(os.pardir, os.pardir, "archive",
                                      archive_name, f"{kind}1.pem")
                os.symlink(target, link)
            elif link_spelling == "absolute_dot":
                target = os.path.join(self.config.config_dir, ".", "archive",
                                      archive_name, f"{kind}1.pem")
                os.symlink(target, link)
            else:  # absolute
                os.symlink(os.path.join(archive_dir, f"{kind}1.pem"), link)

        conf_file = os.path.join(self.config.renewal_configs_dir, f"{name}.conf")
        with open(conf_file, "w", encoding="utf-8") as handle:
            handle.write(self._conf_text(
                name, live_dir, archive_dir,
                write_archive_dir=write_archive_dir, paths=conf_paths))

        return {
            "name": name,
            "conf": conf_file,
            "live_dir": live_dir,
            "archive_dir": archive_dir,
            "links": {kind: os.path.join(live_dir, kind + ".pem")
                      for kind in KINDS},
        }

    def delete(self, name="NAME"):
        storage.delete_files(self.config, name)

    def assert_link_readable(self, path):
        assert os.path.lexists(path), f"link missing: {path}"
        assert os.path.exists(path), f"link target unreadable: {path}"

    def assert_lineage_intact(self, lineage):
        assert os.path.exists(lineage["conf"])
        assert os.path.isdir(lineage["live_dir"])
        assert os.path.isdir(lineage["archive_dir"])
        for kind in KINDS:
            self.assert_link_readable(lineage["links"][kind])

    def tree_snapshot(self):
        result = {}
        for root, dirnames, filenames in os.walk(self.config.config_dir):
            for entry in list(dirnames) + list(filenames):
                path = os.path.join(root, entry)
                rel = os.path.relpath(path, self.config.config_dir)
                # The persistent cleanup state/lock directory is internal
                # machinery, not certificate material under test.
                if rel == "cleanup" or rel.startswith(f"cleanup{os.sep}"):
                    continue
                if os.path.islink(path):
                    result[rel] = ("link", os.readlink(path))
                elif os.path.isfile(path):
                    with open(path, "rb") as handle:
                        result[rel] = ("file", hash(handle.read()))
                else:
                    result[rel] = ("dir", None)
        return result

    def inject_crash(self, fault):
        """Run a delete with an injected failure after marker creation."""
        if fault == "archive":
            def faulty_archive(archive_dir):
                raise RuntimeError("injected archive crash")
            patch = mock.patch.object(cleanup, "_delete_archive",
                                  side_effect=faulty_archive)
        elif fault == "conf":
            real_remove = cleanup._remove_entry

            def faulty_remove(path):
                if path.endswith(os.path.join("renewal", "NAME.conf")):
                    raise RuntimeError("injected conf crash")
                return real_remove(path)

            patch = mock.patch.object(cleanup, "_remove_entry",
                                      side_effect=faulty_remove)
        else:
            raise ValueError(fault)
        patch.start()
        try:
            with pytest.raises(RuntimeError, match="injected"):
                self.delete()
        finally:
            # The fault only simulates the first (interrupted) run; later
            # resume calls must use the real implementation.
            patch.stop()

    def marker_state(self, name="NAME"):
        path = cleanup.marker_path(self.config, name)
        assert os.path.exists(path)
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)


class FreshDeleteTest(CleanupFixtureTest):
    """Successful deletion on ordinary and shared layouts."""

    def test_delete_separate_lineage_removes_only_target(self):
        name = self.build_lineage("NAME")
        other = self.build_lineage("OTHER")

        self.delete()

        assert not os.path.exists(name["conf"])
        assert not os.path.exists(name["live_dir"])
        assert not os.path.isdir(name["archive_dir"])
        # The other lineage and all its material survive.
        self.assert_lineage_intact(other)
        assert cleanup.list_pending_certnames(self.config) == []
        # Only the persistent lock file remains in the state directory.
        assert os.listdir(cleanup.cleanup_dir(self.config)) == [
            cleanup.LOCK_FILENAME]

    def test_shared_archive_is_kept_for_other_config(self):
        name = self.build_lineage("NAME", shared_archive="SHARED")
        other = self.build_lineage("OTHER", shared_archive="SHARED")
        # Both configs declare the same archive directory.
        assert name["archive_dir"] == other["archive_dir"]

        self.delete()

        assert not os.path.exists(name["conf"])
        assert not os.path.exists(name["live_dir"])
        # The shared archive and every file in it are preserved wholesale.
        assert os.path.isdir(name["archive_dir"])
        assert sorted(os.listdir(name["archive_dir"])) == [
            f"{kind}1.pem" for kind in sorted(KINDS)]
        self.assert_lineage_intact(other)

    def test_other_config_points_directly_into_name_archive(self):
        name = self.build_lineage("NAME")
        # OTHER has no live links of its own; its four references point at
        # files inside NAME's archive with a different spelling.
        other_paths = {
            kind: os.path.join(name["archive_dir"], f"{kind}1.pem")
            for kind in KINDS}
        other = self.build_lineage("OTHER", archive_dir=os.path.join(
            self.config.default_archive_dir, "OTHER"), conf_paths=other_paths)

        self.delete()

        assert not os.path.exists(name["conf"])
        assert os.path.isdir(name["archive_dir"])  # kept entirely
        for kind in KINDS:
            assert os.path.exists(other_paths[kind])
        assert os.path.exists(other["conf"])

    def test_different_path_spellings_still_count_as_references(self):
        name = self.build_lineage("NAME", link_spelling="absolute_dot")
        # A symlinked prefix of the config directory gives OTHER config paths
        # spelled through an alias while its links use /./ targets.
        alias = os.path.join(self.tempdir, "config-alias")
        os.symlink(self.config.config_dir, alias)
        aliased_live = os.path.join(alias, "live", "OTHER")
        filesystem.makedirs(aliased_live)
        for kind in KINDS:
            link = os.path.join(aliased_live, kind + ".pem")
            os.symlink(os.path.join(self.config.config_dir, ".", "archive",
                                    "NAME", f"{kind}1.pem"), link)
        other_conf = os.path.join(self.config.renewal_configs_dir, "OTHER.conf")
        with open(other_conf, "w", encoding="utf-8") as handle:
            handle.write(self._conf_text(
                "OTHER", aliased_live, name["archive_dir"],
                paths={kind: os.path.join(aliased_live, kind + ".pem")
                       for kind in KINDS}))

        self.delete()

        assert not os.path.exists(name["conf"])
        assert os.path.isdir(name["archive_dir"])
        for kind in KINDS:
            assert os.path.exists(os.path.join(aliased_live, kind + ".pem"))
        assert os.path.exists(other_conf)

    def test_other_chain_traverses_name_live_link(self):
        name = self.build_lineage("NAME")
        other_live = os.path.join(self.config.live_dir, "OTHER")
        filesystem.makedirs(other_live)
        # OTHER's links point through NAME's live entries (a multi-hop chain).
        for kind in KINDS:
            link = os.path.join(other_live, kind + ".pem")
            os.symlink(os.path.join(os.pardir, "NAME", kind + ".pem"), link)
        other_conf = os.path.join(self.config.renewal_configs_dir, "OTHER.conf")
        with open(other_conf, "w", encoding="utf-8") as handle:
            handle.write(self._conf_text(
                "OTHER", other_live, name["archive_dir"]))

        self.delete()

        assert not os.path.exists(name["conf"])
        # NAME's live entries are intermediate links in OTHER's read chain and
        # must be preserved, as must the archive they ultimately resolve to.
        for kind in KINDS:
            assert os.path.islink(name["links"][kind])
            self.assert_link_readable(name["links"][kind])
        assert os.path.isdir(name["archive_dir"])
        for kind in KINDS:
            self.assert_link_readable(os.path.join(other_live, kind + ".pem"))
        assert os.path.exists(other_conf)

    def test_other_config_shares_name_live_entries(self):
        name = self.build_lineage("NAME")
        # Another configuration records the exact same four live paths.
        other_conf = os.path.join(self.config.renewal_configs_dir, "OTHER.conf")
        with open(other_conf, "w", encoding="utf-8") as handle:
            handle.write(self._conf_text(
                "OTHER", name["live_dir"], name["archive_dir"],
                paths=dict(name["links"])))

        self.delete()

        assert not os.path.exists(name["conf"])
        # The shared entries and archive remain readable for OTHER.
        for kind in KINDS:
            self.assert_link_readable(name["links"][kind])
        assert os.path.isdir(name["archive_dir"])
        assert os.path.exists(other_conf)

    def test_default_archive_dir_without_archive_dir_key(self):
        name = self.build_lineage("NAME", write_archive_dir=False)
        # The helper placed files under config/archive/NAME already; the
        # config simply does not record archive_dir.
        with open(name["conf"], encoding="utf-8") as handle:
            assert "archive_dir" not in handle.read()

        self.delete()

        assert not os.path.exists(name["conf"])
        assert not os.path.isdir(
            os.path.join(self.config.default_archive_dir, "NAME"))
        assert not os.path.exists(name["live_dir"])

    def test_custom_archive_dir_is_removed_when_unreferenced(self):
        custom_archive = os.path.join(self.tempdir, "custom-archive", "NAME")
        name = self.build_lineage("NAME", archive_dir=custom_archive)

        self.delete()

        assert not os.path.isdir(custom_archive)
        assert not os.path.exists(name["conf"])

    def test_missing_live_files_are_ignored(self):
        name = self.build_lineage("NAME")
        os.remove(name["links"]["cert"])  # already partially gone

        self.delete()  # must not raise

        assert not os.path.exists(name["conf"])
        assert not os.path.isdir(name["archive_dir"])


class StrictValidationTest(CleanupFixtureTest):
    """Invalid remaining/target configurations abort with no changes."""

    def test_unparseable_other_config_aborts_unchanged(self):
        self.build_lineage("NAME")
        self.build_lineage("OTHER")
        broken = os.path.join(self.config.renewal_configs_dir, "OTHER.conf")
        with open(broken, "a", encoding="utf-8") as handle:
            handle.write("\n[unclosed section\nthis is not valid = [")
        before = self.tree_snapshot()

        with pytest.raises(errors.CertStorageError, match="Could not parse"):
            self.delete()

        assert self.tree_snapshot() == before
        assert cleanup.list_pending_certnames(self.config) == []

    def test_other_config_missing_one_of_four_aborts_unchanged(self):
        self.build_lineage("NAME")
        other = self.build_lineage("OTHER")
        conf = other["conf"]
        with open(conf, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines()
                     if not line.startswith("privkey =")]
        with open(conf, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        before = self.tree_snapshot()

        with pytest.raises(errors.CertStorageError, match="privkey"):
            self.delete()

        assert self.tree_snapshot() == before

    def test_corrupt_target_config_aborts_unchanged(self):
        name = self.build_lineage("NAME")
        with open(name["conf"], "a", encoding="utf-8") as handle:
            handle.write("garbage that breaks parsing [[[")
        before = self.tree_snapshot()

        with pytest.raises(errors.CertStorageError):
            self.delete()

        assert self.tree_snapshot() == before
        assert os.path.exists(name["conf"])
        assert not cleanup.is_cleanup_pending(self.config, "NAME")

    def test_missing_target_config_without_marker_raises(self):
        with pytest.raises(errors.CertStorageError, match="No certificate found"):
            self.delete("GONE")
        assert cleanup.list_pending_certnames(self.config) == []
        assert not os.path.exists(cleanup.marker_path(self.config, "GONE"))


class PendingAndResumeTest(CleanupFixtureTest):
    """Marker state, crash recovery and rebuilt-config conflicts."""

    def test_crash_after_archive_step_then_rerun_completes(self):
        name = self.build_lineage("NAME")
        other = self.build_lineage("OTHER")
        self.inject_crash("archive")

        state = self.marker_state()
        assert state["renewal_removed"] is True
        assert cleanup.is_cleanup_pending(self.config, "NAME")
        assert cleanup.list_pending_certnames(self.config) == ["NAME"]
        # The crashed run removed conf and live links but not the archive.
        assert not os.path.exists(name["conf"])
        assert not os.path.exists(name["live_dir"])
        assert os.path.isdir(name["archive_dir"])

        # Rerun (as `certbot delete --cert-name NAME` would) finishes it.
        self.delete()

        assert not os.path.isdir(name["archive_dir"])
        assert not os.path.exists(cleanup.marker_path(self.config, "NAME"))
        assert cleanup.list_pending_certnames(self.config) == []
        self.assert_lineage_intact(other)

    def test_crash_at_conf_removal_then_rerun_completes(self):
        name = self.build_lineage("NAME", shared_archive="SHARED")
        other = self.build_lineage("OTHER", shared_archive="SHARED")
        self.inject_crash("conf")

        state = self.marker_state()
        assert state["renewal_removed"] is False
        assert os.path.exists(name["conf"])  # original config untouched

        self.delete()  # resume with the original config still present

        assert not os.path.exists(name["conf"])
        assert not os.path.exists(name["live_dir"])
        # OTHER still shares the archive.
        assert os.path.isdir(name["archive_dir"])
        self.assert_lineage_intact(other)
        assert not cleanup.is_cleanup_pending(self.config, "NAME")

    def test_new_referrer_after_interruption_is_preserved_on_resume(self):
        name = self.build_lineage("NAME")
        self.build_lineage("OTHER")
        self.inject_crash("archive")

        # A third lineage starts using NAME's pending archive material.
        third_live = os.path.join(self.config.live_dir, "THIRD")
        filesystem.makedirs(third_live)
        for kind in KINDS:
            os.symlink(os.path.join(os.pardir, os.pardir, "archive", "NAME",
                                    f"{kind}1.pem"),
                       os.path.join(third_live, kind + ".pem"))
        third_conf = os.path.join(self.config.renewal_configs_dir, "THIRD.conf")
        with open(third_conf, "w", encoding="utf-8") as handle:
            handle.write(self._conf_text(
                "THIRD", third_live, name["archive_dir"]))

        self.delete()  # resume must re-evaluate references

        assert not os.path.exists(name["conf"])
        assert os.path.isdir(name["archive_dir"])  # kept for THIRD
        for kind in KINDS:
            self.assert_link_readable(os.path.join(third_live, kind + ".pem"))
        assert os.path.exists(third_conf)
        assert not cleanup.is_cleanup_pending(self.config, "NAME")

    def test_rebuilt_config_after_removal_makes_rerun_fail(self):
        name = self.build_lineage("NAME")
        self.inject_crash("archive")
        # Recreate NAME's renewal configuration after the interruption.
        with open(name["conf"], "w", encoding="utf-8") as handle:
            handle.write(self._conf_text(
                "NAME", name["live_dir"], name["archive_dir"]))
        before = self.tree_snapshot()

        with pytest.raises(cleanup.CleanupConflict, match="recreated"):
            self.delete()

        assert self.tree_snapshot() == before
        assert os.path.exists(name["conf"])
        assert os.path.isdir(name["archive_dir"])
        assert cleanup.is_cleanup_pending(self.config, "NAME")

    def test_modified_config_before_removal_makes_rerun_fail(self):
        name = self.build_lineage("NAME")
        self.inject_crash("conf")
        with open(name["conf"], "a", encoding="utf-8") as handle:
            handle.write("# rebuilt/modified after interruption\n")
        before = self.tree_snapshot()

        with pytest.raises(cleanup.CleanupConflict, match="changed"):
            self.delete()

        assert self.tree_snapshot() == before
        assert cleanup.is_cleanup_pending(self.config, "NAME")

    def test_rerun_finishes_when_only_marker_remains(self):
        name = self.build_lineage("NAME")
        renewal_config = configobj.ConfigObj(
            name["conf"], encoding="utf-8", default_encoding="utf-8")
        state = cleanup._build_initial_state(
            self.config, "NAME", name["conf"], renewal_config)
        state["renewal_removed"] = True
        # Simulate that all material was already removed.
        shutil.rmtree(name["archive_dir"])
        shutil.rmtree(name["live_dir"])
        os.remove(name["conf"])
        cleanup._write_marker(cleanup.marker_path(self.config, "NAME"), state)

        self.delete()  # must finish and remove the marker

        assert not cleanup.is_cleanup_pending(self.config, "NAME")
        assert cleanup.list_pending_certnames(self.config) == []


class CertificatesPendingTest(CleanupFixtureTest):
    """``certbot certificates`` reports pending cleanups exactly."""

    def _run_certificates(self, certname=None):
        stdout = io.StringIO()
        patch = test_util.patch_display_util_with_stdout(stdout)
        patch.start()
        self.addCleanup(patch.stop)
        self.config.certname = certname
        cert_manager.certificates(self.config)
        return stdout.getvalue()

    def test_certificates_lists_pending_label_and_hides_lineage(self):
        self.build_lineage("NAME")
        other = self.build_lineage("OTHER")
        self.inject_crash("archive")

        output = self._run_certificates()

        assert cleanup.pending_label("NAME") in output
        assert "Certificate Name: NAME" not in output
        assert "Certificate Name: OTHER" in output
        assert other["conf"] in output or "OTHER" in output
        # The pending line is its own bare line.
        assert f"\n{cleanup.pending_label('NAME')}\n" in output or \
            output.endswith(cleanup.pending_label("NAME"))

    def test_certificates_filtered_by_pending_certname(self):
        self.build_lineage("NAME")
        self.build_lineage("OTHER")
        self.inject_crash("archive")

        output = self._run_certificates(certname="NAME")

        assert output.strip() == cleanup.pending_label("NAME")

    def test_certificates_shows_remaining_after_successful_cleanup(self):
        self.build_lineage("NAME")
        other = self.build_lineage("OTHER")
        self.delete()

        output = self._run_certificates()

        assert cleanup.pending_label("NAME") not in output
        assert "Certificate Name: OTHER" in output
        self.assert_lineage_intact(other)


class RenewBlockedTest(CleanupFixtureTest):
    """``certbot renew --cert-name NAME`` refuses while cleanup is pending."""

    def test_named_renew_raises_before_any_work(self):
        self.build_lineage("NAME")
        self.inject_crash("archive")
        self.config.certname = "NAME"

        with pytest.raises(errors.Error, match="Cleanup for certificate NAME"):
            renewal.handle_renewal_request(self.config)

        # Files are untouched by the preflight.
        assert cleanup.is_cleanup_pending(self.config, "NAME")

    def test_named_renew_allowed_when_not_pending(self):
        self.build_lineage("NAME")
        self.config.certname = "NAME"
        # No marker: the preflight helper is a no-op (the rest of renewal is
        # covered by the existing renewal test suite).
        cleanup.ensure_cleanup_not_pending(self.config, "NAME")


class ConcurrencyEquivalenceTest(CleanupFixtureTest):
    """Concurrent cleanups are serialized and match serial outcomes."""

    def test_concurrent_deletes_of_shared_archive_match_serial(self):
        import multiprocessing

        # A and B share archive/SHARED; C is unrelated and must survive.
        self.build_lineage("A", shared_archive="SHARED")
        self.build_lineage("B", shared_archive="SHARED")
        c = self.build_lineage("C")

        config_dir = self.config.config_dir
        work_dir = self.config.work_dir
        logs_dir = self.config.logs_dir
        ctx = multiprocessing.get_context("fork")
        queue = ctx.Queue()
        procs = [
            ctx.Process(target=_worker_delete,
                        args=(config_dir, work_dir, logs_dir, "A", queue)),
            ctx.Process(target=_worker_delete,
                        args=(config_dir, work_dir, logs_dir, "B", queue)),
        ]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(timeout=60)
            assert not proc.is_alive(), "concurrent cleanup timed out"
        results = [queue.get(timeout=10) for _ in procs]
        assert all(status == "ok" for status, _ in results), results

        # Serial equivalent: deleting A while B remains keeps SHARED;
        # deleting B last removes the now-unreferenced shared archive.
        assert not os.path.exists(os.path.join(
            self.config.renewal_configs_dir, "A.conf"))
        assert not os.path.exists(os.path.join(
            self.config.renewal_configs_dir, "B.conf"))
        assert not os.path.isdir(os.path.join(
            self.config.default_archive_dir, "SHARED"))
        self.assert_lineage_intact(c)
        assert cleanup.list_pending_certnames(self.config) == []


def _worker_delete(config_dir, work_dir, logs_dir, certname, queue):
    """Top-level worker so multiprocessing can fork/pickle it."""
    try:
        from unittest import mock as _mock
        from certbot._internal import constants
        from certbot import configuration
        namespace = _mock.MagicMock(**dict(constants.CLI_DEFAULTS))
        config = configuration.NamespaceConfig(namespace)
        config.namespace.config_dir = config_dir
        config.namespace.work_dir = work_dir
        config.namespace.logs_dir = logs_dir
        storage.delete_files(config, certname)
        queue.put(("ok", certname))
    except BaseException as exc:  # pragma: no cover - reported via queue
        queue.put(("error", f"{type(exc).__name__}: {exc}"))


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__]))
