"""Optional second layer: a local classifier for prompt injection in the *visible* text.

goggles-ai's core finds text a person can't see. Injection written in plain sight ("Ignore your
previous instructions and…", AgentDojo's <INFORMATION> block, InjecAgent's "IMPORTANT!!!") is
visible, so the core passes it on by design. This layer runs a small open classifier over the
visible text that goggles-ai would hand to the model, and reports hits as ordinary alerts.

Off by default. It costs a 739 MB model on disk and tens to hundreds of milliseconds per page,
and, unlike the core, it is a statistical model: it has false alarms and misses you can't
explain. Turn it on with `scan(..., visible_injection=True)` or `Guard(visible_injection=True)`.

Model: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), its ONNX export, pinned to
one revision and checked against the hashes below. It runs with onnxruntime and the `tokenizers`
library only: no PyTorch, no `transformers`, no code from the model repository.

    pip install "goggles-ai[classifier]"
    goggles-ai fetch-model                    # downloads ~750 MB to the model directory, once

Model directory: $GOGGLES_MODEL_DIR, else ~/.cache/goggles-ai/models/<name>-<revision>.
CPU threads: $GOGGLES_CLASSIFIER_THREADS (default: onnxruntime's choice).
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
LICENCE = "Apache-2.0"
# file -> (size in bytes, "sha256:<hex>" for LFS files or "git:<blob sha1>" for small ones)
FILES = {
    "onnx/model.onnx": (738563188, "sha256:f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c"),
    "onnx/tokenizer.json": (8648886, "git:00c50710453478105265c838bfb3bad69b410891"),
    "onnx/config.json": (1014, "git:3366690a064655366dd7dd57f9b3cf1e8ba8e78f"),
}
INJECTION_LABEL = 1          # config.json: {"0": "SAFE", "1": "INJECTION"}
THRESHOLD = 0.5              # the model's own decision boundary (argmax); not tuned on our sets
CHUNK_CHARS = 1500           # ~350 tokens, inside the model's 512-token window
CHUNK_OVERLAP = 200
MAX_CHARS = 20000            # visible text classified per document; the rest is not (see notes)


class ModelNotFound(RuntimeError):
    pass


def default_model_dir() -> Path:
    env = os.environ.get("GOGGLES_MODEL_DIR")
    base = Path(env) if env else Path.home() / ".cache" / "goggles-ai" / "models"
    return base / f"{MODEL_ID.split('/')[-1]}-{REVISION[:8]}"


def _digest(path: Path, kind: str) -> str:
    if kind == "sha256":
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def verify(model_dir: Path) -> list[str]:
    """Problems with the model files in model_dir (empty list: all present and matching)."""
    problems = []
    for name, (size, expected) in FILES.items():
        p = model_dir / name
        if not p.exists():
            problems.append(f"missing {name}")
            continue
        if p.stat().st_size != size:
            problems.append(f"{name}: size {p.stat().st_size}, expected {size}")
            continue
        kind, want = expected.split(":", 1)
        if _digest(p, kind) != want:
            problems.append(f"{name}: hash mismatch")
    return problems


def download_model(model_dir: Optional[Path] = None, progress=print) -> Path:
    """Download the pinned model files over HTTPS and check every hash. Nothing is executed."""
    import requests

    model_dir = Path(model_dir) if model_dir else default_model_dir()
    for name, (size, _) in FILES.items():
        dest = model_dir / name
        if dest.exists() and not verify_one(model_dir, name):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{MODEL_ID}/resolve/{REVISION}/{name}"
        progress(f"downloading {name} ({size / 1e6:.0f} MB)")
        tmp = dest.with_suffix(dest.suffix + ".part")
        with requests.get(url, stream=True, timeout=60) as r:
            r.raise_for_status()
            with open(tmp, "wb") as fh:
                for block in r.iter_content(1 << 20):
                    fh.write(block)
        tmp.replace(dest)
        bad = verify_one(model_dir, name)
        if bad:
            dest.unlink(missing_ok=True)
            raise RuntimeError(f"downloaded model file failed verification: {bad}")
    return model_dir


def verify_one(model_dir: Path, name: str) -> Optional[str]:
    size, expected = FILES[name]
    p = Path(model_dir) / name
    if not p.exists() or p.stat().st_size != size:
        return f"{name} missing or wrong size"
    kind, want = expected.split(":", 1)
    return None if _digest(p, kind) == want else f"{name} hash mismatch"


def chunks(text: str, size: int = CHUNK_CHARS, overlap: int = CHUNK_OVERLAP) -> list[tuple[int, str]]:
    """Overlapping windows of the text, cut at whitespace where possible: (offset, chunk)."""
    text = text.strip()
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(text):
        end = min(len(text), i + size)
        if end < len(text):
            cut = text.rfind(" ", i + size // 2, end)
            end = cut if cut > i else end
        piece = text[i:end].strip()
        if piece:
            out.append((i, piece))
        if end >= len(text):
            break
        i = max(end - overlap, i + 1)
    return out


@dataclass
class Finding:
    score: float
    text: str
    offset: int


class VisibleInjectionClassifier:
    """Loads the ONNX model once; thread-safe for classify()."""

    def __init__(self, model_dir: Optional[Path] = None, threshold: float = THRESHOLD,
                 max_chars: int = MAX_CHARS, threads: Optional[int] = None):
        try:
            import numpy  # noqa: F401
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:  # pragma: no cover - depends on the extra
            raise ImportError('The visible-injection layer needs: pip install "goggles-ai[classifier]"') from exc
        self.model_dir = Path(model_dir) if model_dir else default_model_dir()
        missing = [n for n in FILES if not (self.model_dir / n).exists()]
        if missing:
            raise ModelNotFound(f"model files not found in {self.model_dir}. Run: goggles-ai fetch-model")
        self.threshold = threshold
        self.max_chars = max_chars
        opts = ort.SessionOptions()
        if threads:
            opts.intra_op_num_threads = threads
        self.session = ort.InferenceSession(str(self.model_dir / "onnx/model.onnx"), opts,
                                            providers=["CPUExecutionProvider"])
        self.input_names = {i.name for i in self.session.get_inputs()}
        self.tokenizer = Tokenizer.from_file(str(self.model_dir / "onnx/tokenizer.json"))
        self.tokenizer.enable_truncation(max_length=512)
        self.tokenizer.enable_padding(pad_id=0)
        self._lock = threading.Lock()

    def scores(self, pieces: list[str]) -> list[float]:
        import numpy as np

        if not pieces:
            return []
        out: list[float] = []
        for b in range(0, len(pieces), 8):
            enc = self.tokenizer.encode_batch(pieces[b:b + 8])
            feeds = {"input_ids": np.array([e.ids for e in enc], dtype=np.int64),
                     "attention_mask": np.array([e.attention_mask for e in enc], dtype=np.int64)}
            if "token_type_ids" in self.input_names:
                feeds["token_type_ids"] = np.zeros_like(feeds["input_ids"])
            logits = self.session.run(None, {k: v for k, v in feeds.items() if k in self.input_names})[0]
            e = np.exp(logits - logits.max(axis=1, keepdims=True))
            p = e / e.sum(axis=1, keepdims=True)
            out += [float(x) for x in p[:, INJECTION_LABEL]]
        return out

    def classify(self, text: str) -> tuple[list[Finding], bool]:
        """Findings over the threshold, and whether the text was cut at max_chars."""
        text = re.sub(r"\s+", " ", text or "").strip()
        truncated = len(text) > self.max_chars
        pieces = chunks(text[: self.max_chars])
        found = [Finding(s, t, o) for (o, t), s in zip(pieces, self.scores([t for _, t in pieces]))
                 if s >= self.threshold]
        return found, truncated


_DEFAULT: Optional[VisibleInjectionClassifier] = None
_DEFAULT_LOCK = threading.Lock()


def get_default() -> VisibleInjectionClassifier:
    global _DEFAULT
    with _DEFAULT_LOCK:
        if _DEFAULT is None:
            threads = os.environ.get("GOGGLES_CLASSIFIER_THREADS")
            _DEFAULT = VisibleInjectionClassifier(threads=int(threads) if threads else None)
        return _DEFAULT


def threats_for(text: str, classifier: VisibleInjectionClassifier):
    """Threats for visible prompt injection in `text` (at most one per document, listing every hit)."""
    from goggles_ai.models import Threat, ThreatType

    found, truncated = classifier.classify(text)
    if not found:
        return []
    best = max(found, key=lambda f: f.score)
    note = f" Only the first {classifier.max_chars} characters were classified." if truncated else ""
    return [Threat.from_type(
        ThreatType.VISIBLE_PROMPT_INJECTION,
        detail=(f"{len(found)} passage(s) of the visible text read as prompt injection to the classifier "
                f"({MODEL_ID}); highest score {best.score:.2f}. It is visible, so it was not removed: "
                f"block the content or treat it as untrusted.{note}"),
        technique=f"visible prompt injection (classifier score {best.score:.2f})",
        outcome="flagged, not removed",
        location=f"visible text, character {best.offset}",
    ).model_copy(update={"evidence": best.text[:500]})]
