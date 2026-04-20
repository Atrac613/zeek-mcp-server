from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


class DeploymentAssetsTestCase(unittest.TestCase):
    def test_shell_scripts_are_bash_parseable(self) -> None:
        for script_path in (
            ROOT / "scripts" / "deploy_remote.sh",
            ROOT / "scripts" / "install_systemd_service.sh",
            ROOT / "scripts" / "run_server.sh",
        ):
            result = subprocess.run(
                ["bash", "-n", str(script_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, msg=f"{script_path}: {result.stderr}")

    def test_systemd_env_example_uses_operational_defaults(self) -> None:
        payload = (ROOT / "deploy" / "systemd" / "zeek-mcp-server.env.example").read_text()
        self.assertIn("ZEEK_MCP_TRANSPORT=streamable-http", payload)
        self.assertIn("ZEEK_MCP_HOST=127.0.0.1", payload)
        self.assertIn("ZEEK_MCP_SPOOL_DIR=/var/log/zeek/current", payload)
        self.assertIn("ZEEK_MCP_SUMMARY_PATH=/var/lib/zeek-mcp/latest-summary.json", payload)

    def test_install_systemd_service_supports_dry_run(self) -> None:
        result = subprocess.run(
            [
                str(ROOT / "scripts" / "install_systemd_service.sh"),
                "--target-dir",
                str(ROOT),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("Dry run enabled. No changes will be made.", result.stdout)
        self.assertIn("Unit path:", result.stdout)
        self.assertIn("ExecStart=", result.stdout)

    def test_install_systemd_service_rejects_root_derived_user(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fake_bin = Path(temp_dir)
            fake_id = fake_bin / "id"
            fake_id.write_text("#!/usr/bin/env bash\nif [[ \"$1\" == \"-un\" ]]; then\n  echo root\nelse\n  /usr/bin/id \"$@\"\nfi\n")
            fake_id.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            result = subprocess.run(
                [
                    str(ROOT / "scripts" / "install_systemd_service.sh"),
                    "--target-dir",
                    str(ROOT),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("root is not allowed as the systemd User= account", result.stderr)

    def test_run_server_script_sets_service_defaults(self) -> None:
        payload = (ROOT / "scripts" / "run_server.sh").read_text()
        self.assertIn('ZEEK_MCP_TRANSPORT:=streamable-http', payload)
        self.assertIn('ZEEK_MCP_HOST:=127.0.0.1', payload)
        self.assertIn('ZEEK_MCP_PORT:=8000', payload)
        self.assertIn('ZEEK_MCP_STREAMABLE_HTTP_PATH:=/mcp', payload)

    def test_install_script_mentions_service_user_access_checks(self) -> None:
        payload = (ROOT / "scripts" / "install_systemd_service.sh").read_text()
        self.assertIn("Existing Zeek paths that already exist are checked for read access", payload)
        self.assertIn('check_service_user_path "${summary_path}" "summary file" "-r"', payload)
        self.assertIn('check_service_user_path "${TARGET_DIR}/${VENV_DIR}/bin/python" "virtualenv python" "-x"', payload)

    def test_deploy_script_supports_optional_build_tool_upgrade(self) -> None:
        payload = (ROOT / "scripts" / "deploy_remote.sh").read_text()
        self.assertIn("--upgrade-build-tools", payload)
        self.assertIn('upgrade_build_tools="$7"', payload)
        self.assertIn('elif ! "${venv_dir}/bin/python" -c "import setuptools"', payload)

    def test_service_user_and_group_options_are_removed_from_scripts(self) -> None:
        install_payload = (ROOT / "scripts" / "install_systemd_service.sh").read_text()
        deploy_payload = (ROOT / "scripts" / "deploy_remote.sh").read_text()
        self.assertNotIn("--service-user", install_payload)
        self.assertNotIn("--service-user", deploy_payload)
        self.assertNotIn("--service-group", install_payload)
        self.assertNotIn("--service-group", deploy_payload)

    def test_systemd_unit_template_uses_runner_and_env_file(self) -> None:
        payload = (ROOT / "deploy" / "systemd" / "zeek-mcp-server.service.template").read_text()
        self.assertIn("EnvironmentFile=-__ENV_FILE__", payload)
        self.assertIn("Environment=ZEEK_MCP_VENV_DIR=__VENV_DIR__", payload)
        self.assertIn("ExecStart=__TARGET_DIR__/scripts/run_server.sh", payload)


if __name__ == "__main__":
    unittest.main()
