"""File checkpoints: a copy of every file before a write tool changes it, so /undo and
/rewind can put it back. Stored in the session folder, so they survive a crash.

Only the harness's write tools (write_file, edit_file and any tool with risk "write" and a
"path" argument) are covered. Changes made through bash are not.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class Checkpoint:
    seq: int
    turn: int  # index into Agent.turn_starts at the time of the write
    path: str
    existed: bool
    tool: str
    restored: bool = False


class Checkpoints:
    def __init__(self, session_dir: Path):
        self.dir = session_dir / "checkpoints"
        self.items: list[Checkpoint] = []
        self._load()

    def _index(self) -> Path:
        return self.dir / "index.json"

    def _load(self) -> None:
        try:
            self.items = [Checkpoint(**x) for x in json.loads(self._index().read_text())]
        except (OSError, ValueError, TypeError):
            self.items = []

    def _save(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self._index().with_suffix(".tmp")
        tmp.write_text(json.dumps([asdict(c) for c in self.items], indent=1))
        tmp.replace(self._index())

    def move_to(self, session_dir: Path) -> None:
        """After /fork or /resume: keep using the same history in a new folder."""
        new = Checkpoints(session_dir)
        if not new.items and self.items:
            new.dir.mkdir(parents=True, exist_ok=True)
            for c in self.items:
                src = self.dir / f"{c.seq}.bin"
                if src.exists():
                    (new.dir / src.name).write_bytes(src.read_bytes())
            new.items = list(self.items)
            new._save()
        self.dir, self.items = new.dir, new.items

    def before_write(self, path: Path, turn: int, tool: str) -> None:
        path = path.resolve()
        if path.is_dir():
            return
        seq = (self.items[-1].seq + 1) if self.items else 1
        self.dir.mkdir(parents=True, exist_ok=True)
        existed = path.is_file()
        if existed:
            try:
                (self.dir / f"{seq}.bin").write_bytes(path.read_bytes())
            except OSError:
                return
        self.items.append(Checkpoint(seq, turn, str(path), existed, tool))
        self._save()

    def pending(self) -> list[Checkpoint]:
        return [c for c in self.items if not c.restored]

    def _restore_one(self, c: Checkpoint) -> str:
        p = Path(c.path)
        if c.existed:
            data = (self.dir / f"{c.seq}.bin").read_bytes()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            msg = f"restored {p}"
        else:
            if p.exists():
                p.unlink()
            msg = f"removed {p} (it did not exist before)"
        c.restored = True
        return msg

    def undo_last(self) -> list[str]:
        """Revert the most recent write that is not yet reverted."""
        todo = self.pending()
        if not todo:
            return []
        out = [self._restore_one(todo[-1])]
        self._save()
        return out

    def undo_from_turn(self, turn: int) -> list[str]:
        """Revert every write made in turn `turn` or later, newest first. Each file ends up
        as it was before the first of those writes."""
        out = []
        for c in reversed(self.pending()):
            if c.turn >= turn:
                out.append(self._restore_one(c))
        self._save()
        return out

    def files_since(self, turn: int) -> list[str]:
        return sorted({c.path for c in self.pending() if c.turn >= turn})
