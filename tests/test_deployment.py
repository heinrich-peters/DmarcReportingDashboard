import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DeploymentTests(unittest.TestCase):
    def test_zip_install_and_update_preserve_local_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            archive_path = workspace / "export.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                for folder in (
                    "dmarc", "public", "app", "config", "deploy", "docs", "sql"
                ):
                    for path in (ROOT / folder).rglob("*"):
                        if path.is_file() and "__pycache__" not in path.parts:
                            archive.write(
                                path, Path("export folder") / path.relative_to(
                                    ROOT
                                )
                            )
            with zipfile.ZipFile(archive_path) as archive:
                archive.extractall(workspace / "extracted")
            source = workspace / "extracted" / "export folder"
            destination = workspace / "staging"
            script = source / "deploy/install.sh"
            command = ["bash", str(script)]
            environment = dict(os.environ)
            environment["PATH"] = "/usr/bin:/bin"
            first = subprocess.run(
                command + ["install", "--destdir", str(destination)],
                cwd="/", env=environment, capture_output=True, text=True,
                check=True,
            )
            self.assertIn("install complete", first.stdout)
            self.assertFalse((source / ".git").exists())
            favicon = destination / "opt/dmarc/www/favicon.ico"
            self.assertEqual(favicon.read_bytes(),
                             (ROOT / "public/favicon.ico").read_bytes())
            favicon.write_bytes(b"OLD ICON")
            config = destination / "etc/dmarc/importer.toml"
            config.write_text("# existing private configuration\n")
            config.chmod(0o600)
            apache = destination / "etc/apache2/sites-available/dmarc.conf"
            apache.write_text("# existing Apache configuration\n")
            fpm = destination / "etc/php/8.4/fpm/pool.d/dmarc.conf"
            fpm.write_text("; existing FPM configuration\n")
            public = destination / "opt/dmarc/www/index.php"
            public.write_text("OLD CODE")
            custom = destination / "opt/dmarc/local-file"
            custom.write_text("preserve")
            second = subprocess.run(
                command + ["update", "--destdir", str(destination)],
                cwd="/", env=environment, capture_output=True, text=True,
                check=True,
            )
            self.assertIn("update complete", second.stdout)
            self.assertEqual(
                config.read_text(), "# existing private configuration\n"
            )
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
            self.assertIn(
                "REPLACE_WITH_", Path(str(config) + ".dist").read_text()
            )
            self.assertEqual(apache.read_text(),
                             "# existing Apache configuration\n")
            self.assertEqual(fpm.read_text(), "; existing FPM configuration\n")
            self.assertEqual(custom.read_text(), "preserve")
            self.assertEqual(public.read_bytes(),
                             (ROOT / "public/index.php").read_bytes())
            self.assertEqual(favicon.read_bytes(),
                             (ROOT / "public/favicon.ico").read_bytes())
            self.assertTrue(
                (destination / "opt/dmarc/app/database.php").is_file()
            )
            self.assertTrue(
                (destination / "usr/share/doc/dmarc/security.md").is_file()
            )
            self.assertFalse(
                (destination / "opt/dmarc/www/importer.toml").exists()
            )
            self.assertFalse((destination / "var/www/dmarc").exists())

    def test_update_from_legacy_web_layout_preserves_files_and_warns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = ["bash", str(ROOT / "deploy/install.sh")]
            subprocess.run(
                command + ["install", "--destdir", directory],
                capture_output=True, text=True, check=True,
            )
            legacy = root / "var/www/dmarc"
            legacy.mkdir(parents=True)
            shutil.move(root / "opt/dmarc/www", legacy / "public")
            shutil.move(root / "opt/dmarc/app", legacy / "app")
            old_page = legacy / "public/index.php"
            old_page.write_text("legacy local code")
            apache = root / "etc/apache2/sites-available/dmarc.conf"
            fpm = root / "etc/php/8.4/fpm/pool.d/dmarc.conf"
            for config in (apache, fpm):
                config.write_text(config.read_text().replace(
                    "/opt/dmarc/www", "/var/www/dmarc/public"
                ).replace("/opt/dmarc/app", "/var/www/dmarc/app"))
            secrets = root / "etc/dmarc/importer.toml"
            original_secrets = secrets.read_bytes()
            result = subprocess.run(
                command + ["update", "--destdir", directory],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("still uses legacy web paths", result.stderr)
            self.assertEqual(old_page.read_text(), "legacy local code")
            self.assertEqual(secrets.read_bytes(), original_secrets)
            self.assertEqual(
                (root / "opt/dmarc/www/index.php").read_bytes(),
                (ROOT / "public/index.php").read_bytes(),
            )
            self.assertEqual(
                (root / "opt/dmarc/app/database.php").read_bytes(),
                (ROOT / "app/database.php").read_bytes(),
            )
            for config in (apache, fpm):
                self.assertIn("/var/www/dmarc/public", config.read_text())
                self.assertIn(
                    "/opt/dmarc/www", Path(str(config) + ".dist").read_text()
                )

    def test_invalid_update_and_staging_activation_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            for arguments in (
                ["update", "--destdir", directory],
                ["install", "--destdir", directory, "--activate"],
                ["install", "--destdir", directory, "--apache-mode", "wrong"],
            ):
                with self.subTest(arguments=arguments):
                    result = subprocess.run(
                        ["bash", str(ROOT / "deploy/install.sh")] + arguments,
                        capture_output=True, text=True,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("ERROR:", result.stderr)

    def test_existing_host_mode_is_persisted_and_preserves_include(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = ["bash", str(ROOT / "deploy/install.sh")]
            subprocess.run(
                command + ["install", "--destdir", directory,
                           "--apache-mode", "existing"],
                check=True, capture_output=True, text=True,
            )
            include = root / "etc/apache2/dmarc-existing.conf"
            self.assertTrue(include.is_file())
            include.write_text("# local mount configuration\n")
            result = subprocess.run(
                command + ["update", "--destdir", directory],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("Apache mode: existing", result.stdout)
            self.assertEqual(
                (root / "etc/dmarc/apache-mode").read_text(), "existing\n"
            )
            self.assertEqual(
                include.read_text(), "# local mount configuration\n"
            )
            self.assertEqual(
                Path(str(include) + ".dist").read_bytes(),
                (ROOT / "deploy/apache-existing.conf").read_bytes(),
            )
            self.assertFalse((root / "etc/apache2/sites-enabled").exists())
            (root / "etc/dmarc/apache-mode").write_text("")
            invalid = subprocess.run(
                command + ["update", "--destdir", directory],
                capture_output=True, text=True,
            )
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("Invalid saved Apache mode", invalid.stderr)

    def test_symlink_destination_rejected_without_writing_through_it(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            destination = workspace / "staging"
            external = workspace / "external"
            external.mkdir()
            destination.mkdir()
            (destination / "opt").symlink_to(
                external, target_is_directory=True
            )
            result = subprocess.run(
                ["bash", str(ROOT / "deploy/install.sh"), "install",
                 "--destdir", str(destination)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Symlinked destination", result.stderr)
            self.assertEqual(list(external.iterdir()), [])

    def test_symlinked_www_and_private_app_directories_are_rejected(self):
        for folder in ("www", "app"):
            with (
                self.subTest(folder=folder),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                external = root / "external"
                external.mkdir()
                destination = root / "staging"
                application = destination / "opt/dmarc"
                application.mkdir(parents=True)
                (application / folder).symlink_to(
                    external, target_is_directory=True
                )
                result = subprocess.run(
                    ["bash", str(ROOT / "deploy/install.sh"), "install",
                     "--destdir", str(destination)],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Symlinked destination", result.stderr)
                self.assertEqual(list(external.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
