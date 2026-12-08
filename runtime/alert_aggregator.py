#!/usr/bin/env python3
"""
alert_aggregator.py
Kết hợp AI output + Suricata eve.json -> final alerts CSV
Usage: python3 alert_aggregator.py <ai_csv> <eve_json> <output_prefix>
"""
import sys, json, csv, os
import pandas as pd

def load_eve_alerts(eve_file):
    alerts = []
    if not os.path.exists(eve_file):
        return alerts
    with open(eve_file) as f:
        for line in f:
            try:
                obj = json.loads(line.strip())
                if obj.get("event_type") == "alert":
                    alerts.append({
                        "src_ip": obj.get("src_ip", ""),
                        "dst_ip": obj.get("dest_ip", ""),
                        "proto":  obj.get("proto", ""),
                        "alert_sig": obj.get("alert", {}).get("signature", ""),
                        "severity":  obj.get("alert", {}).get("severity", 0),
                    })
            except:
                continue
    return alerts

def main():
    if len(sys.argv) < 4:
        print("Usage: alert_aggregator.py <ai_csv> <eve_json> <output_prefix>")
        sys.exit(1)

    ai_csv      = sys.argv[1]
    eve_json    = sys.argv[2]
    out_prefix  = sys.argv[3]

    # Load AI output
    if not os.path.exists(ai_csv):
        print(f"[!] AI CSV not found: {ai_csv}")
        sys.exit(1)

    df = pd.read_csv(ai_csv)
    print(f"[*] AI flows: {len(df)}")

    # Load Suricata alerts
    eve_alerts = load_eve_alerts(eve_json)
    print(f"[*] Suricata alerts: {len(eve_alerts)}")

    # Chỉ giữ flows bị phát hiện là attack
    attack_df = df[df["final_label"].str.upper() != "BENIGN"].copy()
    print(f"[*] AI attack flows: {len(attack_df)}")

    # Ghi output
    out_csv = out_prefix + ".csv"
    attack_df.to_csv(out_csv, index=False)
    print(f"[+] Saved {len(attack_df)} alerts -> {out_csv}")

    # Ghi Suricata alerts riêng nếu có
    if eve_alerts:
        eve_out = out_prefix + "_suricata.csv"
        with open(eve_out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["src_ip","dst_ip","proto","alert_sig","severity"])
            w.writeheader()
            w.writerows(eve_alerts)
        print(f"[+] Suricata alerts -> {eve_out}")

if __name__ == "__main__":
    main()
