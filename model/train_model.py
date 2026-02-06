import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
import joblib

# Load dataset
data = pd.read_csv("dataset/intrusion.csv", header=None)

# Select useful features
X = data[[0, 4, 5]]  # duration, src_bytes, dst_bytes
y = data[41]         # attack label

# Attack mapping
def map_attack(label):
    if label == "normal":
        return "Normal"
    elif label in ["neptune", "smurf", "teardrop"]:
        return "DoS"
    elif label in ["satan", "ipsweep", "nmap"]:
        return "Port Scan"
    elif label in ["guess_passwd", "ftp_write"]:
        return "Brute Force"
    elif label in ["back", "land"]:
        return "DDoS"
    else:
        return "DoS"  # default mapping

y_mapped = y.apply(map_attack)

# Encode labels
le = LabelEncoder()
y_encoded = le.fit_transform(y_mapped)

# Train model
model = RandomForestClassifier(n_estimators=100)
model.fit(X, y_encoded)

# Save model and encoder
joblib.dump(model, "model.pkl")
joblib.dump(le, "label_encoder.pkl")

print("Model trained successfully.")
