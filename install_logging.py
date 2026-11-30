"""Stream captured command output during the first-boot provisioning run."""

from __future__ import annotations

import codecs
import contextlib
import datetime as dt
import locale
import os
import shlex
import subprocess
import sys
import threading
import time
from typing import Iterator


def _logged_run(args, *positional, **kwargs):
    """Run a subprocess normally, but tee captured output while setup is active."""
    original_run = _STATE["original_run"]
    started = time.monotonic()
    command = args[0] if args else ""
    shown = shlex.join(str(part) for part in command) if isinstance(command, (list, tuple)) else str(command)
    print(f"\n[{_timestamp()}] RUN: {shown}", flush=True)
    capture = kwargs.get("capture_output", False)
    want_out = capture or kwargs.get("stdout") == subprocess.PIPE
    want_err = capture or kwargs.get("stderr") == subprocess.PIPE
    if not (want_out or want_err):
        try:
            result = original_run(args, *positional, **kwargs)
        except Exception as exc:
            print(f"[{_timestamp()}] ERROR after {time.monotonic() - started:.1f}s: {exc}", flush=True)
            raise
        print(f"[{_timestamp()}] EXIT {result.returncode} after {time.monotonic() - started:.1f}s", flush=True)
        return result

    if positional:
        raise TypeError("live setup logging supports subprocess.run(args, **kwargs) only")
    if capture and ("stdout" in kwargs or "stderr" in kwargs):
        raise ValueError("stdout and stderr arguments may not be used with capture_output")
    check = kwargs.pop("check", False)
    timeout = kwargs.pop("timeout", None)
    input_value = kwargs.pop("input", None)
    text_mode = kwargs.pop("text", kwargs.pop("universal_newlines", False))
    encoding = kwargs.pop("encoding", None) or locale.getpreferredencoding(False)
    errors = kwargs.pop("errors", None) or "strict"
    kwargs.pop("capture_output", None)
    kwargs.pop("stdout", None)
    kwargs.pop("stderr", None)
    stdin = kwargs.get("stdin")
    if input_value is not None:
        if stdin is not None:
            raise ValueError("stdin and input arguments may not both be used")
        kwargs["stdin"] = subprocess.PIPE
    kwargs["stdout"] = subprocess.PIPE if want_out else None
    kwargs["stderr"] = subprocess.PIPE if want_err else None
    kwargs["bufsize"] = 0
    output: list[bytes] = []
    error_output: list[bytes] = []
    threads: list[threading.Thread] = []
    process = None
    try:
        process = subprocess.Popen(args, **kwargs)
        if input_value is not None:
            input_bytes = (input_value.encode(encoding, errors) if isinstance(input_value, str)
                           else input_value)
            try:
                process.stdin.write(input_bytes)
                process.stdin.close()
            except BrokenPipeError:
                pass

        def pump(pipe, chunks: list[bytes], target) -> None:
            decoder = codecs.getincrementaldecoder(encoding)(errors=errors) if text_mode else None
            while True:
                chunk = os.read(pipe.fileno(), 4096)
                if not chunk:
                    break
                chunks.append(chunk)
                display = decoder.decode(chunk) if decoder else chunk.decode(encoding, errors)
                target.write(display)
                target.flush()
            if decoder:
                tail = decoder.decode(b"", final=True)
                if tail:
                    target.write(tail)
                    target.flush()
            pipe.close()

        if want_out:
            threads.append(threading.Thread(target=pump, args=(process.stdout, output, sys.stdout), daemon=True))
        if want_err:
            threads.append(threading.Thread(target=pump, args=(process.stderr, error_output, sys.stderr), daemon=True))
        for thread in threads:
            thread.start()
        try:
            returncode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            returncode = process.wait()
            for thread in threads:
                thread.join()
            out_value = b"".join(output)
            err_value = b"".join(error_output)
            if text_mode:
                out_value = out_value.decode(encoding, errors)
                err_value = err_value.decode(encoding, errors)
            raise subprocess.TimeoutExpired(args, timeout, output=out_value, stderr=err_value)
        for thread in threads:
            thread.join()
    except Exception as exc:
        if process is None:
            print(f"[{_timestamp()}] ERROR after {time.monotonic() - started:.1f}s: {exc}", flush=True)
        raise

    stdout_bytes = b"".join(output)
    stderr_bytes = b"".join(error_output)
    stdout_value = _to_text(stdout_bytes, encoding, errors) if text_mode else stdout_bytes
    stderr_value = _to_text(stderr_bytes, encoding, errors) if text_mode else stderr_bytes
    completed = subprocess.CompletedProcess(args, returncode,
                                            stdout_value if want_out else None,
                                            stderr_value if want_err else None)
    print(f"[{_timestamp()}] EXIT {returncode} after {time.monotonic() - started:.1f}s", flush=True)
    if check and returncode:
        raise subprocess.CalledProcessError(returncode, args, output=completed.stdout,
                                            stderr=completed.stderr)
    return completed


def _to_text(value: bytes, encoding: str, errors: str) -> str:
    return value.decode(encoding, errors).replace("\r\n", "\n").replace("\r", "\n")


def _timestamp() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


_STATE: dict[str, object] = {"original_run": None}


@contextlib.contextmanager
def live_subprocess_logging() -> Iterator[None]:
    """Temporarily stream every captured subprocess output to the install log."""
    if _STATE["original_run"] is not None:
        yield
        return
    original_run = subprocess.run
    _STATE["original_run"] = original_run
    subprocess.run = _logged_run
    try:
        yield
    finally:
        subprocess.run = original_run
        _STATE["original_run"] = None
