# Computer Info Checker

Collecting computer hardware information and analyzing system security with Python.

## Collected information

| Information | Computer architecture topic | Security topic |
|---|---|---|
| CPU model and core count | CPU structure | Identifying the system environment |
| CPU architecture | Instruction set | Analyzing the program execution environment |
| RAM capacity and usage | Main memory | Monitoring system resources |
| Storage capacity | Secondary storage | Managing storage |
| Operating system | System software | Managing security updates |
| GPU | Graphics processing unit | Analyzing system configuration |
| System uptime | OS management | Checking system health |

## Security checks

Each item is rated **OK / Caution / Danger** based on the collected data.

- 32-bit vs. 64-bit environment (ASLR and DEP memory protection)
- RAM usage (caution at 75%, danger at 90%) and storage usage (caution at 80%, danger at 90%)
- Whether the OS is still supported, and the date of the last security update
- GPU driver age (caution if older than one year)
- System uptime (reboot recommended after 7 days, strongly after 14 days)

> The program's output is in Korean.

## Usage

Requires Python 3.8+ and uses only the standard library. If `psutil` is installed, CPU usage is shown as well.

```bash
python cli_ui.py                  # interactive CLI menu
python cli_ui.py --all            # print everything at once
python computer_info_checker.py   # print a text report and save it to files
```

Reports are saved to the `reports/` folder as `.txt` and `.json`.

Supports Windows, Linux and macOS.

## Files

- `computer_info_checker.py` — data collection, security analysis, report saving
- `cli_ui.py` — CLI screen with colors, boxes and usage bars
