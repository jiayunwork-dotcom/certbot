#!/usr/bin/env python3
"""Demonstrate reference-aware certbot deletion and cleanup recovery.

This example uses the archive fixture shipped with the Certbot test suite
(``certbot/tests/testdata/sample-archive``) and drives the same cleanup code
that ``certbot delete --cert-name NAME`` and
``certbot revoke --cert-name NAME --delete-after-revoke`` use.

Run it from a source checkout with Certbot importable, for example::

    python certbot/examples/cleanup_recovery_demo.py

The equivalent command-line usage is::

    # Safe deletion when another configuration shares the archive:
    certbot --config-dir <dir> delete --cert-name NAME

    # While a cleanup is pending (interrupted run), certificates shows:
    #   Cleanup Pending: NAME
    certbot --config-dir <dir> certificates
    # Renewal is refused before contacting the CA:
    certbot --config-dir <dir> --cert-name NAME renew
    # Rerun delete to finish the interrupted cleanup (no CA contact):
    certbot --config-dir <dir> delete --cert-name NAME
"""
import os
import shutil
import sys
import tempfile
from unittest import mock

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_CERTBOT_DIR = os.path.dirname(SCRIPT_DIR)
SAMPLE_ARCHIVE = os.path.join(
    REPO_CERTBOT_DIR, "src", "certbot", "tests", "testdata", "sample-archive")

KINDS = ("cert", "chain", "fullchain", "privkey")


def copy_sample_archive(archive_dir):
    os.makedirs(archive_dir, exist_ok=True)
    for kind in KINDS:
        shutil.copy2(os.path.join(SAMPLE_ARCHIVE, f"{kind}1.pem"),
                     os.path.join(archive_dir, f"{kind}1.pem"))


def build_lineage(root, name, archive_name=None):
    """Create a realistic live/<name> symlink layout plus renewal config."""
    config_dir = os.path.join(root, "config")
    renewal_dir = os.path.join(config_dir, "renewal")
    live_dir = os.path.join(config_dir, "live", name)
    archive_name = archive_name or name
    archive_dir = os.path.join(config_dir, "archive", archive_name)
    os.makedirs(renewal_dir, exist_ok=True)
    os.makedirs(live_dir, exist_ok=True)
    copy_sample_archive(archive_dir)
    with open(os.path.join(live_dir, "README"), "w", encoding="utf-8") as handle:
        handle.write("certbot live directory\n")
    for kind in KINDS:
        link = os.path.join(live_dir, kind + ".pem")
        target = os.path.join(os.pardir, os.pardir, "archive",
                              archive_name, f"{kind}1.pem")
        os.symlink(target, link)
    conf = os.path.join(renewal_dir, f"{name}.conf")
    with open(conf, "w", encoding="utf-8") as handle:
        for kind in KINDS:
            handle.write(f"{kind} = {os.path.join(live_dir, kind + '.pem')}\n")
        handle.write(f"archive_dir = {archive_dir}\n\n")
        handle.write("[renewalparams]\n")
        handle.write("server = https://example.invalid/directory\n")
        handle.write("authenticator = standalone\n")
    return {"conf": conf, "live_dir": live_dir, "archive_dir": archive_dir}


def make_config(root, extra_args):
    from certbot._internal import cli
    from certbot._internal.plugins import disco
    config_dir = os.path.join(root, "config")
    args = [
        "--config-dir", config_dir,
        "--work-dir", os.path.join(root, "work"),
        "--logs-dir", os.path.join(root, "logs"),
        *extra_args,
    ]
    return cli.prepare_and_parse_args(disco.PluginsRegistry.find_all(), args)


def readable(path):
    return os.path.lexists(path) and os.path.exists(path)


def section(title):
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def main():
    if not os.path.isdir(SAMPLE_ARCHIVE):
        print(f"ERROR: archive fixture not found at {SAMPLE_ARCHIVE}. "
              "Run this script from a Certbot source checkout.", file=sys.stderr)
        return 2

    from certbot import errors
    from certbot._internal import cert_manager
    from certbot._internal import cleanup
    from certbot._internal import renewal
    from certbot._internal import storage
    from certbot._internal.display import obj as display_obj

    display_obj.set_display(display_obj.NoninteractiveDisplay(sys.stdout))

    root = tempfile.mkdtemp(prefix="certbot-cleanup-demo-")
    print(f"Using temporary Certbot tree: {root}")
    try:
        # ---------------------------------------------------------------
        # Scenario 1: two lineages share one archive; delete NAME.
        # ---------------------------------------------------------------
        section("1. Shared archive: delete NAME must preserve OTHER's material")
        name = build_lineage(root, "NAME", archive_name="SHARED")
        other = build_lineage(root, "OTHER", archive_name="SHARED")
        config = make_config(root, ["delete", "--cert-name", "NAME", "-n"])
        storage.delete_files(config, "NAME")

        assert not os.path.exists(name["conf"]), "NAME.conf should be gone"
        assert not os.path.exists(name["live_dir"]), "NAME live dir should be gone"
        assert os.path.isdir(name["archive_dir"]), "shared archive must be kept"
        assert os.path.exists(other["conf"]), "OTHER.conf must remain"
        assert os.path.isdir(other["archive_dir"]), "OTHER archive must remain"
        for kind in KINDS:
            assert readable(os.path.join(other["live_dir"], f"{kind}.pem")), \
                f"OTHER {kind} link must still resolve"
        print("OK: NAME config/live links removed; archive/SHARED and all of")
        print("    OTHER's live links and archive files are intact.")

        # ---------------------------------------------------------------
        # Scenario 2: interrupted cleanup + resume + pending reporting.
        # ---------------------------------------------------------------
        section("2. Interrupted cleanup: pending status, renew block, resume")
        root2 = tempfile.mkdtemp(prefix="certbot-cleanup-recovery-")
        try:
            name2 = build_lineage(root2, "NAME")
            build_lineage(root2, "OTHER")
            config2 = make_config(root2, ["delete", "--cert-name", "NAME", "-n"])

            real_delete_archive = cleanup._delete_archive

            def crash_before_archive(archive_dir):
                raise RuntimeError("simulated process crash mid-cleanup")

            with mock.patch.object(cleanup, "_delete_archive",
                                   side_effect=crash_before_archive):
                try:
                    storage.delete_files(config2, "NAME")
                except RuntimeError as exc:
                    print(f"Simulated interruption: {exc}")

            assert cleanup.is_cleanup_pending(config2, "NAME")
            print(f"Pending markers after crash: "
                  f"{cleanup.list_pending_certnames(config2)}")

            print("\n-- certbot certificates (pending view) --")
            cert_config = make_config(root2, ["certificates"])
            cert_manager.certificates(cert_config)

            print("\n-- certbot --cert-name NAME renew (must fail before CA) --")
            renew_config = make_config(
                root2, ["renew", "--cert-name", "NAME", "-n"])
            try:
                renewal.handle_renewal_request(renew_config)
            except errors.Error as exc:
                print(f"Renew refused as expected: {exc}")
            else:
                raise AssertionError("renew should have been blocked")

            print("\n-- rerun certbot delete --cert-name NAME (resume) --")
            storage.delete_files(config2, "NAME")
            assert not cleanup.is_cleanup_pending(config2, "NAME")
            assert not os.path.isdir(name2["archive_dir"]), \
                "exclusive NAME archive should be removed on resume"
            assert not os.path.exists(name2["conf"])
            assert os.path.exists(os.path.join(
                root2, "config", "renewal", "OTHER.conf"))
            assert readable(os.path.join(
                root2, "config", "live", "OTHER", "cert.pem"))
            print("OK: rerun finished the cleanup without contacting a CA;")
            print("    OTHER and its archive are still present.")
        finally:
            shutil.rmtree(root2, ignore_errors=True)

        section("DEMO OK")
        print("All cleanup and recovery checks passed.")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
