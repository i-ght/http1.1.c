#!/bin/sh
# Deletes everything build.sh made in bin/.
cd "$(dirname "$0")"
find bin -mindepth 1 ! -name .gitkeep -delete
