"""CLI regressions: complete reads, preserved bodies, and failed writes."""
from pathlib import Path
import resource
import signal
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def run(tool, *args, **kwargs):
    return subprocess.run([str(ROOT / tool), *map(str, args)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)


class Tools(unittest.TestCase):
    def test_read_errors(self):
        for tool, args in [('zingsum', (ROOT,)), ('zing-forge', (ROOT, '0'))]:
            result = run(tool, *args)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')

    def test_pipe_and_file_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'input'
            for data in [b'', b'x', bytes(range(256)) * 8193]:
                path.write_bytes(data)
                file = run('zingsum', path)
                for args in [(), ('-',)]:
                    pipe = run('zingsum', *args, input=data)
                    self.assertEqual(pipe.returncode, 0, pipe.stderr)
                    self.assertEqual(pipe.stdout.split()[0], file.stdout.split()[0])

    def test_invalid_targets_leave_file_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'input'
            path.write_bytes(b'keep this')
            for target in ['', 'garbage', '123junk', '-1', ' 1', '18446744073709551616']:
                result = run('zing-forge', path, target)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(path.read_bytes(), b'keep this')

    def test_stdin_respects_current_offset(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(b'skip me: hash this')
            stream.seek(9)
            got = run('zingsum', stdin=stream)
            want = run('zingsum', input=b'hash this')
            self.assertEqual(got.returncode, 0, got.stderr)
            self.assertEqual(got.stdout, want.stdout)

    def test_seal_examples_and_appended_content_survive(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'input'
            body = b'body\n<!-- zing-seal: example -->\nIMPORTANT CONTENT\n'
            path.write_bytes(body)
            path.chmod(0o640)
            for target in ['0x7a696e677a696e67', '0x7a696e677a696e67']:
                result = run('zing-forge', path, target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(path.read_bytes().startswith(body))
                self.assertEqual(path.read_bytes().count(b'<!-- zing-seal:'), 2)
                self.assertTrue(run('zingsum', path).stdout.startswith(b'7a696e677a696e67 '))
                self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            body = path.read_bytes() + b'content appended after a valid seal\n'
            path.write_bytes(body)
            result = run('zing-forge', path, '0x7a696e677a696e67')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(path.read_bytes().startswith(body))

    def test_failed_write_leaves_original_intact(self):
        def limit_writes():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (64, 64))

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'input'
            body = b'original data\n' * 100
            path.write_bytes(body)
            result = run('zing-forge', path, '0x7a696e677a696e67', preexec_fn=limit_writes)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(list(Path(tmp).iterdir()), [path])


if __name__ == '__main__':
    unittest.main()
