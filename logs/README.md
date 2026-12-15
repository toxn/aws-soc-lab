# Real log exports go here.
#
# Nothing in this folder is committed except sample-events.json, which is
# synthetic and safe to share.
#
# Suggested layout:
#   logs/events.json          CloudTrail Event history > Download events > JSON
#   logs/events/*.json.gz     S3 trail files, exactly as downloaded
#
# Run:
#   python3 scripts/analyze_logs.py logs/events.json
#   python3 scripts/analyze_logs.py logs/events/
