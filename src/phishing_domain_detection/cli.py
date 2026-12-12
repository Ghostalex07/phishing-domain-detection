"""Shared helpers used by every command-line tool in this package."""

import argparse
import csv
import logging
import os
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TextIO

# Relative to the current directory on purpose: it works the same for an
# editable checkout, a wheel install and a plain `git clone`, whereas deriving it
# from __file__ breaks as soon as the package is installed somewhere else.
DEFAULT_DATA_DIR = Path("data")

LOG_FORMAT = "%(asctime)s | %(levelname)-7s | %(message)s"

#: Hard ceiling for a whole-file read. The CT dump and the CSV tables are read
#: into memory, so a hostile or accidental multi-gigabyte file must fail as an
#: actionable :class:`PipelineError` instead of exhausting memory. The value is
#: deliberately generous (512 MiB) so ordinary datasets are never truncated;
#: callers that must handle more should stream instead of raising this.
MAX_INPUT_BYTES = 512 * 1024 * 1024

logger = logging.getLogger(__name__)


class PipelineError(Exception):
    """A failure the user can act on: missing file, malformed data, bad flag."""


def _reject_oversized(path: Path, size: int, field: str) -> None:
    if size > MAX_INPUT_BYTES:
        raise PipelineError(
            f"{path}: {field} is {size} bytes, above the {MAX_INPUT_BYTES}-byte input limit"
        )


def read_bytes_limited(path: Path, *, field: str) -> bytes:
    """Read a whole file as bytes, refusing anything above :data:`MAX_INPUT_BYTES`.

    The size is checked from ``stat`` before allocating the read *and* from the
    actual bytes returned afterwards, because a file can grow between the two
    calls. Oversized input is a hard error and is never silently truncated, so a
    downstream stage can never mistake a partial dump for complete evidence.

    Args:
        path: The input file to read.
        field: Human-readable name for the input, used in the error message.

    Raises:
        PipelineError: naming the path, the field and the limit when the file is
            larger than :data:`MAX_INPUT_BYTES`, before or after reading it.
    """
    _reject_oversized(path, path.stat().st_size, field)
    with path.open("rb") as fh:
        # Read at most one byte past the ceiling so a file that grew after
        # ``stat`` cannot force an unbounded allocation; the length check below
        # still rejects it.
        data = fh.read(MAX_INPUT_BYTES + 1)
    _reject_oversized(path, len(data), field)
    return data


def read_text_limited(path: Path, *, field: str) -> str:
    """Read a whole UTF-8 text file under the same bounded-input ceiling.

    Decoding is lossy on purpose (``errors="replace"``), matching every other
    reader: a malformed byte becomes a replacement character and is then
    rejected by the relevant validator, rather than aborting the run with a
    ``UnicodeDecodeError``.
    """
    return read_bytes_limited(path, field=field).decode("utf-8", errors="replace")


def add_common_args(parser: argparse.ArgumentParser) -> None:
    """Attach the flags shared by every subcommand (data dir + verbosity)."""
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help=f"Directory containing the dataset files, relative to the current "
        f"directory (default: {DEFAULT_DATA_DIR})",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug-level logging",
    )


def resolve_path(data_dir: Path, filename: str, override: Path | None) -> Path:
    """Return ``override`` if provided, otherwise ``data_dir / filename``."""
    return override if override is not None else data_dir / filename


def resolve_input(data_dir: Path, filename: str, override: Path | None) -> Path:
    """Resolve a path that must already exist.

    Raises:
        PipelineError: if the file is missing, naming the path and the flags that
            would point somewhere else.
    """
    path = resolve_path(data_dir, filename, override)
    if not path.is_file():
        raise PipelineError(
            f"input file not found: {path}\n"
            f"  create it, or pass --input / --data-dir to point somewhere else"
        )
    return path


def require_fields(fieldnames: Sequence[str] | None, expected: Sequence[str], path: Path) -> None:
    """Validate a CSV header before its rows are read.

    Raises:
        PipelineError: listing every column of ``expected`` that is absent, so a
            truncated or hand-edited CSV fails with a useful message instead of a
            ``KeyError`` from deep inside a loop.
    """
    missing = [name for name in expected if name not in (fieldnames or ())]
    if missing:
        raise PipelineError(f"{path}: missing CSV column(s): {', '.join(missing)}")


def short_repr(value: object, width: int = 80) -> str:
    """Return a quoted, length-capped rendering of untrusted input.

    Reader error messages quote the offending cell so the analyst can find it,
    but that cell came from a scraped file and may be megabytes long or full of
    control characters. Bounding the rendering keeps one bad row from turning a
    one-line :class:`PipelineError` into a wall of terminal output.

    Args:
        value: The untrusted value to render.
        width: Maximum length of the rendered string, including the ellipsis.
    """
    text = repr(value)
    if len(text) > width:
        text = text[: width - 3] + "..."
    return text


def _existing_mode(path: Path) -> int:
    try:
        return path.stat().st_mode & 0o777
    except FileNotFoundError:
        return 0o644


@contextmanager
def atomic_text_writer(path: Path) -> Iterator[TextIO]:
    """Write a text file through a sibling temporary file and ``os.replace``.

    A failure while writing must not leave the previous evidence table truncated.
    The temporary file lives in the destination directory so the final replace is
    atomic on the same filesystem.
    """
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    temporary = Path(temporary_name)
    handle: TextIO | None = None
    try:
        handle = os.fdopen(fd, "w", newline="", encoding="utf-8")
        yield handle
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        handle = None
        temporary.chmod(_existing_mode(path))
        temporary.replace(path)
    except BaseException:
        if handle is not None and not handle.closed:
            handle.close()
        temporary.unlink(missing_ok=True)
        raise


@contextmanager
def atomic_text_writers(paths: Sequence[Path]) -> Iterator[list[TextIO]]:
    """Prepare several sibling temporary files, then replace all destinations.

    Multi-file replace is not a single filesystem transaction, but both outputs
    are fully written and fsynced before either destination is touched. That
    prevents the common failure where one table is new and the other is missing.
    """
    handles: list[TextIO] = []
    temporaries: list[Path] = []
    try:
        for path in paths:
            fd, temporary_name = tempfile.mkstemp(
                prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
            )
            temporaries.append(Path(temporary_name))
            handles.append(os.fdopen(fd, "w", newline="", encoding="utf-8"))
        yield handles
        for handle in handles:
            handle.flush()
            os.fsync(handle.fileno())
        for handle in handles:
            handle.close()
        for temporary, path in zip(temporaries, paths, strict=True):
            temporary.chmod(_existing_mode(path))
            temporary.replace(path)
    except BaseException:
        for handle in handles:
            if not handle.closed:
                handle.close()
        for temporary in temporaries:
            temporary.unlink(missing_ok=True)
        raise


def resolve_threshold(value: float, flag: str) -> float:
    """Validate a similarity threshold.

    Raises:
        PipelineError: if ``value`` is outside ``(0.0, 1.0]``; ``0`` would return
            every pair and anything above ``1`` would silently return none.
    """
    if not 0.0 < value <= 1.0:
        raise PipelineError(f"{flag} must be in (0.0, 1.0], got {value}")
    return value


def run_step(step: Callable[[], None]) -> int:
    """Run one pipeline step and turn expected failures into an exit code.

    Genuine bugs and ``KeyboardInterrupt`` still propagate with their traceback;
    the handlers here cover the failures a user can actually cause or act on.
    Note what is deliberately *not* caught: :class:`ValueError`. A malformed
    file should be rejected at its reader (the ``encoding='utf-8',
    errors='replace'`` arguments on every reader, plus explicit validation), and
    a ``ValueError`` that still reaches here is a bug in this code, which must
    stay visible rather than be reported as bad input.

    Returns:
        ``0`` on success, ``1`` after logging a :class:`PipelineError`, an
        ``OSError`` or a malformed-input ``csv.Error``.
    """
    try:
        step()
    except PipelineError as exc:
        logger.error("%s", exc)
        return 1
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return 1
    except csv.Error as exc:
        logger.error("Malformed CSV: %s", exc)
        return 1
    return 0


def raise_csv_field_limit() -> None:
    """Raise :func:`csv.field_size_limit` to its maximum.

    The stdlib default rejects any field over 128 KiB, which is small enough to
    be reachable by a scraped domain list and would otherwise fail a whole run
    over one long line.
    """
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


def config_logging(verbose: bool = False) -> None:
    """Configure the package logger with human-friendly output.

    ``force=True`` is required: :func:`logging.basicConfig` is a no-op when the
    root logger already has handlers, which silently ignored ``--verbose``
    whenever something else configured logging first.
    """
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format=LOG_FORMAT, datefmt="%H:%M:%S", force=True)
