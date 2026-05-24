# `_archive_TO_DELETE/`

This folder holds files that were moved out of the main project tree during
the pre-submission cleanup pass.

## What's in here

- **Scratch / debug files**: `debug.py`, `dump.py`, `reset_pw.py`,
  `migrate_error.txt`, `cron_debug.txt`, `check_cron.json`, `check_db.json`,
  `commit_history.txt`, `dump_out.txt`, `tick_debug.log`
- **One-off test scripts** that were never part of the proper test suite:
  `test_demo_sast.py`, `test_map.py`, `test_mst.py`, `test_ratelimit.py`,
  `test_ku.py`, `output_test_ku.txt`
- **Empty stub files**: `tests.py` (a 60-byte stub; the real tests are in
  `scanner/tests/`)
- **Old scan-result dumps**: `scan_results.json`, `scan_results.txt`,
  `data_dump.json` (1.6 MB)
- **Stale trace files**: `trace1.txt`, `trace2.txt`, `trace3.txt`,
  `headers.txt`
- **`.env.LOCAL_BACKUP_DO_NOT_SUBMIT`**: a copy of the original `.env`
  containing the real Gmail app password. **DO NOT SUBMIT THIS FILE.** Use it
  to restore your local `.env` after submitting. Rotate the Gmail app
  password immediately — anyone who had access to the original repo could
  read it.

## What to do with this folder

1. **Before zipping the submission**: delete this entire folder.
   ```bash
   rm -rf _archive_TO_DELETE/        # macOS / Linux
   Remove-Item -Recurse _archive_TO_DELETE   # Windows PowerShell
   ```

2. **The folder is in `.gitignore`** so Git will not track its contents — you
   can safely keep it locally while developing without polluting commits.

3. If you want to restore your local `.env` after submission:
   ```bash
   cp _archive_TO_DELETE/.env.LOCAL_BACKUP_DO_NOT_SUBMIT .env
   ```
   (But you should rotate that password regardless.)
