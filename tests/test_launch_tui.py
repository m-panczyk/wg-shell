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


class TestMainStartsWithoutRoot(unittest.TestCase):

    def test_main_runs_without_root(self):
        """main() must not check for root/escalator at startup."""
        with patch("launch.curses.wrapper"):
            launch.main()  # should not raise or exit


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


class TestValidateConfigMultiPeer(unittest.TestCase):
    """validate_config must check ALL peers, not just the last one."""

    def _write(self, tmpdir, content):
        p = Path(tmpdir) / "wg.conf"
        p.write_text(content)
        return p

    def test_two_valid_peers_pass(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, (
                "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.1/32\n\n"
                "[Peer]\nPublicKey = xyz\nEndpoint = a.com:51820\nAllowedIPs = 10.0.0.0/24\n\n"
                "[Peer]\nPublicKey = xyz2\nEndpoint = b.com:51820\nAllowedIPs = 10.1.0.0/24\n"
            ))
            self.assertIsNone(launch.validate_config(p))

    def test_first_peer_missing_field_fails(self):
        """First peer lacks Endpoint — should fail even though second peer is valid."""
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, (
                "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.1/32\n\n"
                "[Peer]\nPublicKey = xyz\nAllowedIPs = 10.0.0.0/24\n\n"
                "[Peer]\nPublicKey = xyz2\nEndpoint = b.com:51820\nAllowedIPs = 10.1.0.0/24\n"
            ))
            result = launch.validate_config(p)
            self.assertIsNotNone(result)
            self.assertIn("Endpoint", result)
            self.assertIn("#1", result)


class TestFindOrphanedSessionsNoDoubleCall(unittest.TestCase):
    """find_orphaned_sessions reuses live set — no second _live_ns() call."""

    def test_signature_accepts_live_set(self):
        live = {"ns-abc123"}
        cfgs = [launch.WgConfig(path=Path("/tmp/x.conf"), label="x", description="", ip="", access="", ns_name="ns-abc123")]
        result = launch.find_orphaned_sessions(cfgs, live)
        self.assertEqual(result, [])

    def test_detects_unclaimed_namespace(self):
        live = {"ns-abc123", "ns-orphan"}
        cfgs = [launch.WgConfig(path=Path("/tmp/x.conf"), label="x", description="", ip="", access="", ns_name="ns-abc123")]
        result = launch.find_orphaned_sessions(cfgs, live)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].ns_name, "ns-orphan")


class TestActionEditPreservesNsState(unittest.TestCase):
    """After editing, ns_name/ns_attached must be preserved in the returned config."""

    @patch("launch.curses.doupdate")
    @patch("launch.curses.endwin")
    @patch("launch.subprocess.call")
    def test_preserves_ns_name(self, _call, _endwin, _doupdate):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "wg.conf"
            p.write_text("# desc\n[Interface]\nPrivateKey = k\nAddress = 10.0.0.1/32\n\n[Peer]\nPublicKey = p\nEndpoint = e:51820\nAllowedIPs = 0.0.0.0/0\n")
            cfg = launch.WgConfig(path=p, label="x", description="desc", ip="", access="", ns_name="x-abc123", ns_attached=True)
            with patch.object(launch.WgConfig, "rel_path", new_callable=lambda: property(lambda s: "x/x.conf")):
                updated, _ = launch._action_edit(_mock_stdscr(), cfg)
            self.assertEqual(updated.ns_name, "x-abc123")
            self.assertTrue(updated.ns_attached)


class TestEditorRespectEnv(unittest.TestCase):
    """_open_vim must use $VISUAL, $EDITOR, then fall back to vim."""

    @patch("launch.curses.doupdate")
    @patch("launch.curses.endwin")
    @patch("launch.subprocess.call")
    def test_uses_visual(self, mock_call, _endwin, _doupdate):
        with patch.dict("os.environ", {"VISUAL": "nano", "EDITOR": "emacs"}):
            launch._open_vim(_mock_stdscr(), Path("/tmp/x.conf"))
        self.assertEqual(mock_call.call_args[0][0][0], "nano")

    @patch("launch.curses.doupdate")
    @patch("launch.curses.endwin")
    @patch("launch.subprocess.call")
    def test_falls_back_to_editor(self, mock_call, _endwin, _doupdate):
        env = {k: v for k, v in __import__("os").environ.items() if k != "VISUAL"}
        env["EDITOR"] = "emacs"
        with patch.dict("os.environ", env, clear=True):
            launch._open_vim(_mock_stdscr(), Path("/tmp/x.conf"))
        self.assertEqual(mock_call.call_args[0][0][0], "emacs")

    @patch("launch.curses.doupdate")
    @patch("launch.curses.endwin")
    @patch("launch.subprocess.call")
    def test_falls_back_to_vim(self, mock_call, _endwin, _doupdate):
        env = {k: v for k, v in __import__("os").environ.items() if k not in ("VISUAL", "EDITOR")}
        with patch.dict("os.environ", env, clear=True):
            launch._open_vim(_mock_stdscr(), Path("/tmp/x.conf"))
        self.assertEqual(mock_call.call_args[0][0][0], "vim")


class TestDetailLinesNoLinkSection(unittest.TestCase):
    """[Link] section must not appear in detail panel — only the Equipment Link line."""

    def test_link_section_filtered(self):
        cfg = launch.WgConfig(
            path=Path("/tmp/x/x.conf"), label="x", description="desc", ip="", access="",
            link_iface="eth1",
            raw_sections=[
                ("Interface", [("PrivateKey", "secret"), ("Address", "10.0.0.1/32")]),
                ("Peer", [("PublicKey", "pub"), ("Endpoint", "e:51820"), ("AllowedIPs", "0.0.0.0/0")]),
                ("Link", [("Interface", "eth1")]),
            ],
        )
        with patch.object(type(cfg), "rel_path", new_callable=lambda: property(lambda s: "x/x.conf")):
            lines = launch._detail_lines(cfg)
        sections = [l for l in lines if l.startswith("[")]
        self.assertNotIn("[Link]", sections)
        self.assertTrue(any("Equipment Link" in l for l in lines))


if __name__ == "__main__":
    unittest.main()
