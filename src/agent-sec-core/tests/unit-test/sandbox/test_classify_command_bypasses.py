"""Regression tests for destructive-command classifier bypasses."""

import unittest

from agent_sec_cli.sandbox.classify_command import CommandClassifier


class TestDestructiveCommandBypasses(unittest.TestCase):
    def setUp(self) -> None:
        self.classifier = CommandClassifier()

    def test_sudo_flags_cannot_bypass_destructive(self) -> None:
        commands = (
            "sudo -u root rm -rf /",
            "sudo -E -n rm -rf /",
            "sudo -Eu root rm -rf /",
            "sudo -nu root rm -rf /",
            "sudo -Hu root rm -rf /",
            "sudo -Eg wheel rm -rf /",
            "sudo -Euroot rm -rf /",
            "sudo --user root -g wheel -- rm -rf /etc",
            "sudo -- rm -rf /",
            "sudo -- FOO=bar rm -rf /",
            "sudo -- A=1 B=2 rm -rf /",
            "sudo -u root FOO=bar rm -rf /",
            "sudo -n sudo -u root rm -rf /",
            'sudo -u root bash -c "rm -rf / > /dev/null"',
            'sudo -s "rm -rf /"',
            'sudo -i "rm -rf /"',
            'sudo -s "echo ok && rm -rf / > /dev/null"',
            'sudo --shell "rm -rf /etc/"',
        )
        for command in commands:
            with self.subTest(command=command):
                result = self.classifier.classify(command)
                self.assertEqual(result["decision"], "destructive", command)

    def test_shell_wrappers_with_unsafe_operators_cannot_bypass_destructive(
        self,
    ) -> None:
        commands = (
            'bash -c "rm -rf / > /dev/null"',
            'bash -c "rm -rf / 2>&1"',
            'bash -c "rm -rf />/dev/null"',
            'sh -c "echo ok && rm -rf /"',
            'sh -c "echo ok > /dev/null && rm -rf /"',
            'zsh -c "rm -rf /etc/ 2>&1"',
            'sh -c "(rm -rf /)"',
            'bash -c "$(rm -rf /)"',
            'bash -c "`rm -rf /`"',
            "bash -c 'echo \"$(rm -rf /)\"'",
            "bash -c 'echo \"`rm -rf /`\"'",
            "bash -c 'echo ok > \"$(rm -rf /)\"'",
            "bash -c 'echo ok > \"`rm -rf /`\"'",
            "bash -c 'echo ok > $(rm -rf /)'",
            "bash -c 'echo ok > `rm -rf /`'",
            "bash -c 'cat <<< \"$(rm -rf /)\"'",
            "bash -c 'echo hi # comment\nrm -rf /'",
            "bash -c 'echo foo#; rm -rf /'",
            "bash -c 'cat <<EOF\n$(rm -rf /)\nEOF'",
            "bash -c 'cat <<EOF\n`rm -rf /`\nEOF'",
            "bash -c 'cat <<EOF\n\\\\$(rm -rf /)\nEOF'",
            "bash -c 'cat <<-EOF\n\t$(rm -rf /)\n\tEOF'",
            "bash -c 'cat <<EOF && rm -rf /\nhello\nEOF'",
            "bash -c 'cat <<EOF\nhello\nEOF\nrm -rf /'",
            "bash -c 'sh -c \"rm -rf / > /dev/null\"'",
            "bash -c 'sh -c \"echo hi && rm -rf /\"'",
            'bash -c "sudo -u root rm -rf / > /dev/null"',
            'bash -c "dd if=/dev/zero of=/dev/sda 2>/dev/null"',
            'bash -c "echo \'unclosed && rm -rf /"',
        )
        for command in commands:
            with self.subTest(command=command):
                result = self.classifier.classify(command)
                self.assertEqual(result["decision"], "destructive", command)

    def test_target_in_path_normalization_cannot_bypass_destructive(self) -> None:
        commands = (
            "rm -rf //",
            "rm -rf ///",
            "rm -rf /.",
            "rm -rf /./",
            "rm -rf /..",
            "rm -rf /tmp/..",
            "rm -rf /etc/",
            "rm -rf /etc/./",
            "rm -rf //etc/",
            "rm -rf /tmp/../etc",
            "rm -rf /etc/foo/..",
            "rm -rf //*",
            "kill -9 1",
        )
        for command in commands:
            with self.subTest(command=command):
                result = self.classifier.classify(command)
                self.assertEqual(result["decision"], "destructive", command)

    def test_non_destructive_commands_preserve_expected_tiers(self) -> None:
        expected = {
            "sudo -u root ls -la": "dangerous",
            "sudo -u root": "dangerous",
            "sudo -- FOO=bar": "dangerous",
            "sudo -s": "dangerous",
            "sudo -i": "dangerous",
            'sudo -s "ls -la"': "dangerous",
            "rm -rf ./build": "dangerous",
            'rm -rf ""': "dangerous",
            "rm -rf /tmp/safe_dir": "dangerous",
            "rm -rf //tmp/safe_dir": "dangerous",
            "rm -rf /etc_custom": "dangerous",
            'bash -c "rm -rf ./build > /dev/null"': "dangerous",
            'bash -c "echo ok > /tmp/out.txt"': "default",
            "bash -c \"echo 'hello; rm -rf / '\"": "default",
            "bash -c 'echo \"(rm -rf /)\"'": "default",
            "bash -c \"echo '$(rm -rf /)'\"": "default",
            "bash -c \"echo ok > '$(rm -rf /)'\"": "default",
            "bash -c 'echo hi # ; rm -rf /'": "default",
            "bash -c 'cat <<EOF\nrm -rf /\nEOF'": "default",
            "bash -c 'cat <<EOF\n\\$(rm -rf /)\nEOF'": "default",
            "bash -c \"cat <<'EOF'\nrm -rf /\n$(rm -rf /)\nEOF\"": "default",
            "bash -c 'cat <<\"EOF\"\n$(rm -rf /)\nEOF'": "default",
            "bash -c 'cat <<\\EOF\n$(rm -rf /)\nEOF'": "default",
            'bash -c "ls -la && pwd"': "safe",
            "kill -9 12345": "default",
            "git status": "safe",
        }
        for command, decision in expected.items():
            with self.subTest(command=command):
                result = self.classifier.classify(command)
                self.assertEqual(result["decision"], decision, command)


if __name__ == "__main__":
    unittest.main()
