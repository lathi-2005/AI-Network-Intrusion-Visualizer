from collections import Counter

def predict(df):
    if df.empty:
        return df

    df["attack"] = "Normal"

    # Count packets per source
    src_counts = Counter(df["src_ip"])

    # Count packets per destination
    dst_counts = Counter(df["dst_ip"])

    # --- DoS detection ---
    for ip, count in src_counts.items():
        if count > 8:   # lowered threshold
            df.loc[df["src_ip"] == ip, "attack"] = "DoS"

    # --- DDoS detection ---
    for ip, count in dst_counts.items():
        if count > 15:  # lowered threshold
            df.loc[df["dst_ip"] == ip, "attack"] = "DDoS"

    # --- Port scan detection ---
    for ip in df["src_ip"].unique():
        ports = df[df["src_ip"] == ip]["dst_port"].dropna().unique()
        if len(ports) > 3:   # lowered threshold
            df.loc[df["src_ip"] == ip, "attack"] = "Port Scan"

    # --- Brute force detection ---
    for ip in df["src_ip"].unique():
        subset = df[df["src_ip"] == ip]
        if len(subset) > 12:   # lowered threshold
            df.loc[df["src_ip"] == ip, "attack"] = "Brute Force"

    # --- MITM detection (ARP) ---
    df.loc[df["protocol"] == "ARP", "attack"] = "MITM"

    return df
