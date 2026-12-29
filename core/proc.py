"""Run a scan tool, and keep what it already wrote when it takes too long."""
import os
import signal
import subprocess
import tempfile
from dataclasses import dataclass


@dataclass
class Result:
    stdout: str
    stderr: str
    """None when the tool was stopped because it took too long"""
    code: int | None

    @property
    def timed_out(self) -> bool:
        return self.code is None

    def last_error(self) -> str:
        """The last thing the tool complained about, on one line."""
        lines = [line.strip() for line in self.stderr.splitlines() if line.strip()]
        return lines[-1][:300] if lines else f"It ended with code {self.code}"


def _kill_tree(process):
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    process.kill()
    process.wait()


def run_tool(cmd: list, timeout: float, input: str = None) -> Result:
    """Raises OSError when the tool cannot be started. Files, not pipes: a child left behind cannot block us."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, tempfile.TemporaryFile() as source:
        source.write((input or "").encode("utf-8"))
        source.seek(0)
        process = subprocess.Popen(cmd, stdin=source, stdout=out, stderr=err,
                                   **({} if os.name == "nt" else {"start_new_session": True}))
        try:
            code = process.wait(timeout)
        except subprocess.TimeoutExpired:
            _kill_tree(process)
            code = None
        except BaseException:
            _kill_tree(process)
            raise
        texts = []
        for file in (out, err):
            file.seek(0)
            texts.append(file.read().decode("utf-8", "replace"))
    return Result(*texts, code)
