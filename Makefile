.PHONY: spike phase2 test clean

spike:
	uv run python scripts/spike.py

phase2:
	uv run python scripts/phase2_eval.py

test:
	uv run pytest -v

clean:
	uv run python -c "import pathlib; [p.unlink() for p in pathlib.Path('backend').glob('detonate.db*') if p.is_file()]"
