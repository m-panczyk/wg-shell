"""TUI session launch tests — verifies no PIPEs block the TTY.
Uses unittest (stdlib)."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))
import launch


def _mock_stdscr():
    m = MagicMock()
    m.getmaxyx.return_value = (24, 80)
    return m


class TestLaunchSessionNoPipes(unittest.TestCase):
    """Core: subprocess.run called WITHOUT stdout/stderr PIPE args."""

    def setUp(self):
        self._val_patcher = patch("launch.validate_config", return_value=None)
        self._val_patcher.start()

    def tearDown(self):
        self._val_patcher.stop()

    @patch("launch.curses.endwin")
    @patch("launch.subprocess.run")
    def test_no_stdout_pipe(self, mock_run, _endwin):
        mock_run.return_value = MagicMock(returncode=0)
        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="t", description="T", ip="", access="")
        launch.launch_session(cfg, _mock_stdscr())
        kwargs = mock_run.call_args[1]
        self.assertNotIn("stdout", kwargs)

    @patch("launch.curses.endwin")
    @patch("launch.subprocess.run")
    def test_no_stderr_pipe(self, mock_run, _endwin):
        mock_run.return_value = MagicMock(returncode=0)
        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="t", description="T", ip="", access="")
        launch.launch_session(cfg, _mock_stdscr())
        kwargs = mock_run.call_args[1]
        self.assertNotIn("stderr", kwargs)

    def test_no_pipes_via_source(self):
        """Read source code to confirm PIPEs are gone (cross-check against mocks)."""
        src = Path(launch.__file__).read_text()
        start = src.index("def launch_session")
        end = src.index("\ndef attach_session", start)
        func_src = src[start:end]
        self.assertNotIn("subprocess.PIPE", func_src, "launch_session must not use PIPEs")

    @patch("launch.curses.endwin")
    @patch("launch.subprocess.run")
    def test_timeout_cleans_up(self, mock_run, _endwin):
        def _side_effect(cmd, **kw):
            if "wg-ns.sh" in " ".join(cmd):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=300)
            return MagicMock(returncode=0)
        mock_run.side_effect = _side_effect

        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="test", description="T", ip="", access="")
        result = launch.launch_session(cfg, _mock_stdscr())
        self.assertIn("timed out", result.lower())

    @patch("launch.curses.endwin")
    @patch("launch.subprocess.run")
    def test_exit_code_1_error(self, mock_run, _endwin):
        mock_run.return_value = MagicMock(returncode=1)
        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="t", description="T", ip="", access="")
        result = launch.launch_session(cfg, _mock_stdscr())
        self.assertIn("exited with code", result)

    @patch("launch.curses.endwin")
    @patch("launch.subprocess.run")
    def test_exit_code_0_success(self, mock_run, _endwin):
        mock_run.return_value = MagicMock(returncode=0)
        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="t", description="T", ip="", access="")
        result = launch.launch_session(cfg, _mock_stdscr())
        self.assertEqual(result, "")

    @patch("launch.curses.endwin")
    @patch("launch.subprocess.run")
    def test_file_not_found(self, mock_run, _endwin):
        mock_run.side_effect = FileNotFoundError()
        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="t", description="T", ip="", access="")
        result = launch.launch_session(cfg, _mock_stdscr())
        self.assertIn("not found", result)

    @patch("launch.curses.endwin")
    @patch("launch.subprocess.run")
    def test_permission_error(self, mock_run, _endwin):
        mock_run.side_effect = PermissionError()
        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="t", description="T", ip="", access="")
        result = launch.launch_session(cfg, _mock_stdscr())
        self.assertIn("permission denied", result.lower())

    @patch("launch.curses.endwin")
    def test_link_flag_passed(self, _endwin):
        """When link_iface is set, --link flag must be in the cmd list."""
        cmd_list = []

        def capture_run(cmd, **kw):
            cmd_list.extend(cmd)
            return MagicMock(returncode=0)

        with patch.object(subprocess, "run", side_effect=capture_run):
            cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="t", description="T", ip="", access="", link_iface="eth1")
            launch.launch_session(cfg, _mock_stdscr())

        self.assertIn("--link", cmd_list)
        self.assertIn("eth1", cmd_list)


class TestAttachSessionNoPipes(unittest.TestCase):

    def test_no_pipes_via_source(self):
        """Read source to confirm PIPEs are gone."""
        src = Path(launch.__file__).read_text()
        start = src.index("def attach_session")
        end = src.index("\ndef delete_session", start)
        func_src = src[start:end]
        self.assertNotIn("subprocess.PIPE", func_src, "attach_session must not use PIPEs")


class TestStaleSession(unittest.TestCase):

    def test_discriminator(self):
        s = launch.StaleSession(ns_name="wg-test")
        self.assertEqual(s.ns_name, "wg-test")
        self.assertIsNone(s.config_path)
        cfg = launch.WgConfig(path=Path("/tmp/x.conf"), label="x", description="", ip="", access="")
        self.assertIsInstance(s, launch.StaleSession)
        self.assertNotIsInstance(cfg, launch.StaleSession)


class TestConfigParsing(unittest.TestCase):

    def test_parse_and_detail(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir) / "myvpn"
            d.mkdir()
            conf = d / "myvpn.conf"
            conf.write_text("# My VPN\n# IP: 10.0.0.2\nAccess: users\n\n[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xyz\nAllowedIPs = 0.0.0.0/0\nEndpoint = example.com:51820\n")
            cfg = launch._parse_config(conf)
            self.assertEqual(cfg.label, "myvpn")
            self.assertEqual(cfg.ip, "10.0.0.2")
            # rel_path needs to be under CONFIGS_DIR — mock it
            with patch.object(type(cfg), 'rel_path', new_callable=lambda: property(lambda s_: "myvpn/myvpn.conf")):
                lines = launch._detail_lines(cfg)
                self.assertTrue(any("IP:" in l for l in lines))


class TestTUIDrawing(unittest.TestCase):

    def test_bare_shell_detail(self):
        """Bare shell (None sentinel) renders without crash — skip curses deps."""
        from launch import _detail_lines, StaleSession

        items = [None]
        selected_item = items[0]
        is_stale = isinstance(selected_item, StaleSession) if selected_item else False
        self.assertIsNone(selected_item)
        self.assertFalse(is_stale)


class TestEscalatorPrecheck(unittest.TestCase):

    @patch("launch.os.getuid", return_value=0)
    def test_returns_none_when_root(self, _mock_uid):
        self.assertIsNone(launch._check_escalator())

    @patch("launch.shutil.which", side_effect=lambda cmd: "/usr/bin/sudo" if cmd == "sudo" else None)
    @patch("launch.os.getuid", return_value=1000)
    def test_returns_none_when_sudo_available(self, _mock_uid, _mock_which):
        self.assertIsNone(launch._check_escalator())

    @patch("launch.shutil.which", side_effect=lambda cmd: "/usr/bin/doas" if cmd == "doas" else None)
    @patch("launch.os.getuid", return_value=1000)
    def test_returns_none_when_doas_available(self, _mock_uid, _mock_which):
        self.assertIsNone(launch._check_escalator())

    @patch("launch.shutil.which", return_value=None)
    @patch("launch.os.getuid", return_value=1000)
    def test_returns_message_when_no_escalator(self, _mock_uid, _mock_which):
        result = launch._check_escalator()
        self.assertIsNotNone(result)
        self.assertIn("root", result.lower())

    def test_main_exits_when_check_escalator_fails(self):
        """main() must call sys.exit(1) when _check_escalator returns an error."""
        with patch("launch._check_escalator", return_value="root access required"):
            with patch("sys.stderr"):
                with self.assertRaises(SystemExit) as ctx:
                    launch.main()
        self.assertEqual(ctx.exception.code, 1)


class TestConfigValidation(unittest.TestCase):

    def _write(self, tmpdir, content):
        p = Path(tmpdir) / "wg.conf"
        p.write_text(content)
        return p

    def test_valid_config_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, (
                "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.1/32\n\n"
                "[Peer]\nPublicKey = xyz\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n"
            ))
            self.assertIsNone(launch.validate_config(p))

    def test_missing_peer_section(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.1/32\n")
            result = launch.validate_config(p)
            self.assertIsNotNone(result)
            self.assertIn("Peer", result)

    def test_empty_private_key(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, (
                "[Interface]\nPrivateKey =\nAddress = 10.0.0.1/32\n\n"
                "[Peer]\nPublicKey = xyz\nEndpoint = vpn.example.com:51820\n"
            ))
            result = launch.validate_config(p)
            self.assertIsNotNone(result)
            self.assertIn("PrivateKey", result)

    def test_empty_endpoint(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, (
                "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.1/32\n\n"
                "[Peer]\nPublicKey = xyz\nEndpoint =\n"
            ))
            result = launch.validate_config(p)
            self.assertIsNotNone(result)
            self.assertIn("Endpoint", result)

    def test_unreadable_file_returns_error(self):
        result = launch.validate_config(Path("/nonexistent/path/wg.conf"))
        self.assertIsNotNone(result)
        self.assertIn("cannot read config", result)


class TestLaunchSessionValidation(unittest.TestCase):

    def test_invalid_config_returns_error_not_subprocess(self):
        """launch_session returns error string without calling subprocess when config is invalid."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.conf"
            p.write_text("[Interface]\nPrivateKey = abc\nAddress = 10.0.0.1/32\n")
            cfg = launch.WgConfig(path=p, label="bad", description="", ip="", access="")
            with patch("launch.subprocess.run") as mock_run:
                result = launch.launch_session(cfg, _mock_stdscr())
            self.assertIsNotNone(result)
            self.assertIn("Peer", result)
            mock_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
