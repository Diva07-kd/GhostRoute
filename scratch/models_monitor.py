import subprocess
import time
import os

os.makedirs('models', exist_ok=True)
print("Initial files:", os.listdir('models'))

# Start the training process
proc = subprocess.Popen([
    ".venv/Scripts/python",
    "scripts/train_all_models.py",
    "--datasets", "goad", "lanl", "mordor", "evtx"
], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

# Monitor the files during training
while proc.poll() is None:
    files = os.listdir('models')
    lgbm_exists = 'lgbm_classifier.pkl' in files
    joblib_exists = 'lightgbm.joblib' in files
    print(f"Monitoring: lgbm_classifier.pkl={lgbm_exists}, lightgbm.joblib={joblib_exists}")
    time.sleep(1)

# Print final result
stdout, stderr = proc.communicate()
print("STDOUT:")
print(stdout)
print("STDERR:")
print(stderr)

files = os.listdir('models')
print("Final files:", files)
