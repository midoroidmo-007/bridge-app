import json
import tempfile
import unittest
from pathlib import Path

from bridge_app.audit import AuditLog
from bridge_app.confirmations import ConfirmationManager
from bridge_app.tools import ToolContext, build_tool_registry


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.requests = []
        self.allow = True
        self.allow_dangerous = True

        def handler(request):
            self.requests.append(request)
            if request.dangerous:
                return self.allow_dangerous
            return self.allow

        self.context = ToolContext(
            audit=AuditLog(),
            confirmations=ConfirmationManager(handler),
            allowed_roots=[self.root],
            platform_name="linux",
        )
        self.registry = build_tool_registry(self.context)

    def tearDown(self):
        self.tempdir.cleanup()

    def result_data(self, result):
        self.assertFalse(result["isError"], result)
        return json.loads(result["content"][0]["text"])

    def test_screen_info(self):
        data = self.result_data(self.registry.call("screen_info", {}))
        self.assertIn("device_model", data)
        self.assertIn("os_version", data)
        self.assertIn("uptime_seconds", data)

    def test_exec_requires_confirmation(self):
        self.allow = False
        result = self.registry.call("exec", {"command": "printf hello"})
        self.assertTrue(result["isError"])
        self.assertEqual(len(self.requests), 1)

    def test_safe_exec(self):
        data = self.result_data(self.registry.call("exec", {"command": "printf hello"}))
        self.assertEqual(data["stdout"], "hello")
        self.assertEqual(data["exit_code"], 0)

    def test_dangerous_exec_requires_second_confirmation(self):
        target = self.root / "keep.txt"
        target.write_text("keep", encoding="utf-8")
        self.allow_dangerous = False
        result = self.registry.call("exec", {"command": f"rm -rf {target}"})
        self.assertTrue(result["isError"])
        self.assertTrue(target.exists())
        self.assertEqual(len(self.requests), 2)
        self.assertTrue(self.requests[-1].dangerous)

    def test_file_write_confirmation_and_backup(self):
        self.allow = False
        denied = self.registry.call("file_write", {"path": "note.txt", "content": "one"})
        self.assertTrue(denied["isError"])
        self.assertFalse((self.root / "note.txt").exists())
        self.allow = True
        self.result_data(self.registry.call("file_write", {"path": "note.txt", "content": "one"}))
        self.result_data(self.registry.call("file_write", {"path": "note.txt", "content": "two"}))
        self.assertEqual((self.root / "note.txt").read_text(encoding="utf-8"), "two")
        self.assertEqual((self.root / "note.txt.bak").read_text(encoding="utf-8"), "one")

    def test_file_read_refuses_secrets_and_traversal(self):
        (self.root / ".env").write_text("TOKEN=abc", encoding="utf-8")
        secret = self.registry.call("file_read", {"path": ".env"})
        self.assertTrue(secret["isError"])
        (self.root / "secret.txt").write_text("password=supersecret", encoding="utf-8")
        secret = self.registry.call("file_read", {"path": "secret.txt"})
        self.assertTrue(secret["isError"])
        traversal = self.registry.call("file_read", {"path": "../outside.txt"})
        self.assertTrue(traversal["isError"])

    def test_tool_list_contains_common_tools(self):
        names = {tool["name"] for tool in self.registry.list_tools()}
        self.assertTrue({"screen_info", "exec", "file_list", "file_read", "file_write", "screenshot"}.issubset(names))

    def test_platform_tool_registration(self):
        self.context.platform_name = "windows"
        windows_names = {tool["name"] for tool in build_tool_registry(self.context).list_tools()}
        self.assertTrue({"list_processes", "open_app", "clipboard_read", "clipboard_write"}.issubset(windows_names))
        self.context.platform_name = "android"
        android_names = {tool["name"] for tool in build_tool_registry(self.context).list_tools()}
        self.assertTrue({"tap", "swipe", "key", "text_input", "notifications", "open_app"}.issubset(android_names))


if __name__ == "__main__":
    unittest.main()
