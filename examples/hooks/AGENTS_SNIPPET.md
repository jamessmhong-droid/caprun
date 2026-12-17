## Shared Compute & Heavy Commands (`caprun`)

Multiple coding agents may share this machine or remote Linux workstation.
Never run unbounded heavy builds, test suites, backtests, or GPU jobs directly:

- Run heavy commands via `caprun run --preset <test|backtest|gpu> -- <command>` (or MCP tool `run_job`).
- If a job detaches, wait with `caprun wait <job_id>` or inspect `caprun logs <job_id>` — never re-submit duplicates.
- Only cancel your own jobs (`caprun cancel <job_id>`). Never use `pkill -f` or `killall`.
- Check live machine headroom with `caprun status` (or view the local dashboard via `caprun ui`).
