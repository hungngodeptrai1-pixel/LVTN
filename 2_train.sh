#!/bin/bash
# BUOC 2: huan luyen Isolation Forest tu dataset.csv -> iforest_models.joblib + iforest_meta.json
cd "$(dirname "$0")"
python3 train_iforest.py "$@"
