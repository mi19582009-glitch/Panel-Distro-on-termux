#!/usr/bin/env bash
while sleep 300; do XS_HOME="/data/data/com.termux/files/home/xraysub" bash "/data/data/com.termux/files/home/xraysub/xs2.sh" prune >/dev/null 2>&1; done
