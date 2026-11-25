# Dataset Guide

Supported benchmark adapters (`backend/app/experiments/adapters.py`):
- **CICIDS2017** (https://www.unb.ca/cic/datasets/ids-2017.html)
- **UNSW-NB15** (https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- **LogHub / HDFS** (https://github.com/logpai/loghub)
- **LogInject-1.0** (https://zenodo.org/records/20436935)
- **AIT-LDS** (https://github.com/ait-aecid/ait-log-data)
- **User-Supplied** CSV, JSON, JSONL, Syslog, Apache/Nginx, plaintext.

Datasets without native prompt-injection labels use clearly marked synthetic adversarial augmentation (`is_synthetic=true`). Always verify dataset licenses before redistribution.
