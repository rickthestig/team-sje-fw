# README: fw_triage.sh

## Overview

`fw_triage.sh` is a shell script designed for automated binary file analysis, particularly useful for firmware triage and embedded system investigations. It leverages tools like `file`, `binwalk`, and `noseyparker` to extract metadata, scan for secrets, and identify embedded files or credentials.

## Features

- **Automatic Dependency Handling:** Installs `noseyparker` if not present.
- **Binary Analysis:** Uses `noseyparker` to scan executables for secrets and metadata.
- **Firmware Extraction:** Uses `binwalk` to extract and analyze embedded filesystems.
- **Credential & Key Detection:** Searches for BusyBox versions, passwd/shadow files, init scripts, and private keys.
- **Batch Processing:** Analyzes all files in the current directory (excluding `.sh` scripts).

## Requirements

- `bash`
- `file`
- `grep`
- `awk`
- `curl` (required for noseyparker install)
- `sudo`
- [`noseyparker`](https://github.com/praetorian-inc/noseyparker) (auto-installed if missing)
- [`binwalk`](https://github.com/ReFirmLabs/binwalk)

## Usage

1. Place the script in the directory containing the files you want to analyze.
2. Make it executable:
    ```bash
    chmod +x fw_triage.sh
    ```
3. Run the script:
    ```bash
    sudo ./fw_triage.sh
    ```

## Output

- Prints analysis results for each file, including type, secrets, embedded credentials, and keys.
- Extracted firmware contents are placed in directories named `_<filename>.extracted`.

## Notes

- The script requires `sudo` privileges to install tools and change file permissions.
- Only files (not directories or `.sh` scripts) are analyzed.
- For best results, run in a clean directory with only target files.

## License

This script is provided as-is, without warranty. Review and use at your own risk.
