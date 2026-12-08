@echo off
cd /d %~dp0
if not exist logs mkdir logs
python server.py >> logs\server-console.log 2>&1
