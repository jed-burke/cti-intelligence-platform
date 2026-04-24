$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$pythonCmd = if ($env:DAILY_NEWS_PYTHON) {
    $env:DAILY_NEWS_PYTHON
} else {
    "C:\Users\JedBu\AppData\Local\Programs\Python\Python313\python.exe"
}

& $pythonCmd scraper.py --domain cti --ai --email --window-hours 24 --anchor-hour 6 --report-timezone America/New_York --total-limit 20
