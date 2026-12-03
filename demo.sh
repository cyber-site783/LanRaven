#!/usr/bin/env bash
# LanRaven demo -- runs the headless scan with demo data (no real LAN needed)
# and saves the report to examples/sample-report.txt
set -e
cd "$(dirname "$0")"

echo "NOTE: this demo is HEADLESS by design -- no GUI window will open."
echo "It only saves a text report. To see the GUI window, run:"
echo "    python3 lanraven.py --demo"
echo ""
echo "[1/3] Checking Python and tkinter..."
python3 --version
python3 -c "import tkinter; print('tkinter OK')"

echo "[2/3] Headless demo scan (labelled demo data, no window)..."
python3 lanraven.py --headless --demo > examples/sample-report.txt

echo "[3/3] Verifying the sample report..."
test -s examples/sample-report.txt && echo "Report saved."

echo ""
echo "Done. Report saved to examples/sample-report.txt"
echo "To open the real GUI:  python3 lanraven.py"
echo "To open the GUI with demo data:  python3 lanraven.py --demo"
echo ""
echo "--- Report preview (first 30 lines) ---"
head -30 examples/sample-report.txt
