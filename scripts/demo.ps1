param(
    [switch]$Api = $false
)

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

if ($Api) {
    python main.py --mode replay --replay-dir sample_logs --serve-api
}
else {
    python main.py --mode replay --replay-dir sample_logs
}
