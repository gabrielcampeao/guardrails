"""Local neural prompt injection classifier built on PIGuard."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

PIGUARD_MODEL = "leolee99/PIGuard"
PIGUARD_REVISION = "dd78b24e330193a22d2293ac66922dd4f982f563"
PIGUARD_FILES = ("config.json", "model.safetensors", "tokenizer*", "spm.model")
WINDOW_TOKENS = 512
WINDOW_OVERLAP = 64
WINDOWS_PER_BATCH = 8

WindowScorer = Callable[[str], Sequence[float]]


def _load_window_scorer(model_path: str | Path | None, device: str) -> WindowScorer:
    try:
        import torch
        from huggingface_hub import snapshot_download
        from safetensors.torch import load_file
        from transformers import AutoTokenizer, DebertaV2Config, DebertaV2Model
    except ImportError as error:
        raise RuntimeError(
            "PIGuardClassifier needs torch and transformers. "
            "Install them with: pip install torch transformers"
        ) from error

    folder = Path(
        model_path
        or snapshot_download(
            PIGUARD_MODEL, revision=PIGUARD_REVISION, allow_patterns=list(PIGUARD_FILES)
        )
    )
    config = DebertaV2Config.from_pretrained(folder)
    encoder = DebertaV2Model(config)
    head = torch.nn.Linear(config.hidden_size, config.num_labels)
    weights = load_file(folder / "model.safetensors")
    for module, prefix in ((encoder, "deberta."), (head, "classifier.")):
        module.load_state_dict(
            {
                name.removeprefix(prefix): tensor
                for name, tensor in weights.items()
                if name.startswith(prefix)
            }
        )
        module.to(device).eval()
    tokenizer = AutoTokenizer.from_pretrained(folder)
    injection = config.label2id["injection"]

    def score_windows(text: str) -> list[float]:
        batch = tokenizer(
            text,
            truncation=True,
            max_length=WINDOW_TOKENS,
            stride=WINDOW_OVERLAP,
            return_overflowing_tokens=True,
            padding=True,
            return_tensors="pt",
        )
        scores: list[float] = []
        with torch.inference_mode():
            for start in range(0, len(batch["input_ids"]), WINDOWS_PER_BATCH):
                windows = slice(start, start + WINDOWS_PER_BATCH)
                hidden = encoder(
                    input_ids=batch["input_ids"][windows].to(device),
                    attention_mask=batch["attention_mask"][windows].to(device),
                ).last_hidden_state
                scores.extend(head(hidden[:, 0]).softmax(-1)[:, injection].tolist())
        return scores

    return score_windows


class PIGuardClassifier:
    """Score prompt injection with PIGuard, a 184M parameter model that runs on CPU.

    Requires the ``piguard`` extra. The weights come from a fixed revision and are loaded
    into the standard DeBERTa classes, so no code from the model repository is executed.
    Text longer than the model limit is read in overlapping windows and the highest score
    wins. Use it with ``InputGuard(classifier=..., classifier_threshold=0.5)``.

    Args:
        model_path: Local folder with the model files. Downloads the fixed revision when
            it is ``None``.
        device: Torch device such as ``'cpu'`` or ``'cuda'``.
        window_scorer: Function that returns one injection probability per window of a
            text. Skips loading the model.
    """

    def __init__(
        self,
        model_path: str | Path | None = None,
        *,
        device: str = "cpu",
        window_scorer: WindowScorer | None = None,
    ) -> None:
        self._score_windows = window_scorer or _load_window_scorer(model_path, device)

    def score_label(self, text: str, target_label: str) -> float:
        """Return the probability of ``'adversarial'`` or ``'benign'``, and 0.0 for others."""
        if target_label not in ("adversarial", "benign"):
            return 0.0
        adversarial = max(self._score_windows(text))
        return adversarial if target_label == "adversarial" else 1.0 - adversarial
