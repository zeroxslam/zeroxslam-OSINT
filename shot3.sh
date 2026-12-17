#!/bin/bash
xfwm4 --replace --compositor=off >/tmp/xfwm.log 2>&1 &
sleep 3
python3 /workspace/zscheck/app.py >/tmp/app.log 2>&1 &
APP=$!
sleep 6
echo "--- wmctrl window list:"
wmctrl -l 2>&1
scrot -o /downloads/shots/43-title-decorated.png
kill $APP 2>/dev/null
