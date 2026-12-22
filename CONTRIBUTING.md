# Contributing

Contributions that strengthen adversarial detection, lower benign false positive rates, expand benchmark coverage, or sharpen mathematical explanations are welcome.

## Environment setup

```bash
python -m venv .venv
pip install -e ".[dev]"
git config core.hooksPath .githooks
git config commit.template .gitmessage
```

Activate the virtual environment before running `pip`. Setting `core.hooksPath` and `commit.template` enables the local commit subject validator.

## Verification gate before opening a pull request

```bash
ruff format --check .
ruff check .
mypy --strict src/guardrails
pytest --cov
python -m scripts.generate_charts
```

Continuous integration runs `ruff`, `mypy --strict`, the full `pytest` suite across Python 3.10 through 3.13, and clean wheel installation checks on every push and pull request.

## Engineering conventions

* **Docstrings on the public API, zero inline comments:** Every module and every public class, function, and method carries a concise docstring. Private helpers carry no docstrings and source files carry zero `#` comments. `tests/test_code_style.py` enforces all three rules automatically.
* **Zero runtime dependencies:** Keep `dependencies = []` in `pyproject.toml`. Remote safety judges (`LlamaGuardCompatibleJudge`, `OpenAIModerationJudge`) communicate over `urllib.request` from the Python standard library.
* **Synchronized benchmarks and charts:** Whenever detector logic or benchmark cases change, rerun `python -m scripts.generate_charts` so `projects/treasury_gateway/benchmark_results.json` and `docs/assets/*.svg` reflect live numbers. The public prompt results need their own run, because they download datasets and a model: `python scripts/benchmark_prompt_injection.py --piguard --json docs/benchmarks/prompt_injection.json`, followed by the charts and the README table. Those prompts only measure, so never choose a threshold, a signature, or a training phrase by looking at them.

## Commit message standard

Commits follow Conventional Commits:

```text
type(scope): concise lowercase summary
```

Allowed types: `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`, `revert`, `style`, `test`.

`.githooks/commit-msg` enforces four rules:

* Subject length of at most 72 characters with no trailing period.
* Lowercase type, optional lowercase alphanumeric scope, and summary starting with a lowercase letter or digit.
* No hyphens or dashes in the subject line.
* A blank line separating the subject from an optional body paragraph.
