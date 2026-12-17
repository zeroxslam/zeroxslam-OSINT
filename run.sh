#!/bin/bash
xfwm4 --daemon --compositor=off >/dev/null 2>&1 &
sleep 1
python3 /workspace/zscheck/shot2.py
